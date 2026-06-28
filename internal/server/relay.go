package server

import (
	"fmt"
	"sync"
	"time"

	"github.com/anthropic/angelcord/internal/protocol"
	"github.com/google/uuid"
)

// Verify RelayStore satisfies Storage at compile time.
var _ Storage = (*RelayStore)(nil)

// RelayStore holds relay-specific data that stays on the server regardless
// of where guild governance state lives. This includes user registrations,
// encrypted message blobs, and sealed guild key bundles.
type RelayStore struct {
	mu            sync.RWMutex
	users         map[string]*protocol.User                      // pubkey -> user
	commitments   map[string]string                              // pubkey -> identity commitment hex
	messages      map[string][]protocol.MessageEnvelope          // guildID -> messages
	dms           map[string][]protocol.DMMessage                // sorted-key -> messages
	signalBundles map[string]SignalPreKeyBundle                  // pubkey -> bundle
	signalOTKs    map[string][]SignalOneTimePreKey               // pubkey -> one-time prekeys
	stateBlobs    map[string]stateBlob                           // guildID -> encrypted state blob
	keysV2        map[string]map[string][]protocol.SealedKeyV2  // guildID -> recipientHash -> sealed keys (multi-epoch)
	guildsBlobs   map[string]string                              // pubKeyHash -> encrypted guilds blob
	nullifiers    map[string]int                                 // "nullifier|scope|guildID" -> count
}

type stateBlob struct {
	epoch            int
	encryptedBlobB64 string
}

func NewRelayStore() *RelayStore {
	return &RelayStore{
		users:         make(map[string]*protocol.User),
		commitments:   make(map[string]string),
		messages:      make(map[string][]protocol.MessageEnvelope),
		dms:           make(map[string][]protocol.DMMessage),
		signalBundles: make(map[string]SignalPreKeyBundle),
		signalOTKs:    make(map[string][]SignalOneTimePreKey),
		stateBlobs:    make(map[string]stateBlob),
		keysV2:        make(map[string]map[string][]protocol.SealedKeyV2),
		guildsBlobs:   make(map[string]string),
		nullifiers:    make(map[string]int),
	}
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

func (s *RelayStore) RegisterUser(name, pubKey string) *protocol.User {
	return s.RegisterUserWithCommitment(name, pubKey, "")
}

func (s *RelayStore) RegisterUserWithCommitment(name, pubKey, identityCommitment string) *protocol.User {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := &protocol.User{Name: name, PubKey: pubKey}
	s.users[pubKey] = u
	if identityCommitment != "" {
		s.commitments[pubKey] = identityCommitment
	}
	return u
}

func (s *RelayStore) GetUser(pubKey string) (*protocol.User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[pubKey]
	return u, ok
}

func (s *RelayStore) UserExists(pubKey string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.users[pubKey]
	return ok
}

func (s *RelayStore) ListUsers() []protocol.User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]protocol.User, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, protocol.User{
			Name:               u.Name,
			PubKey:             u.PubKey,
			IdentityCommitment: s.commitments[u.PubKey],
		})
	}
	return out
}

func (s *RelayStore) GetIdentityCommitment(pubKey string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.commitments[pubKey]
	if !ok {
		return "", fmt.Errorf("no commitment for pubkey")
	}
	return c, nil
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

func (s *RelayStore) StoreMessage(guildID, ciphertextB64 string) (*protocol.MessageEnvelope, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	env := protocol.MessageEnvelope{
		ID:            uuid.New().String(),
		GuildID:       guildID,
		CiphertextB64: ciphertextB64,
		Timestamp:     time.Now(),
	}
	s.messages[guildID] = append(s.messages[guildID], env)
	return &env, nil
}

func (s *RelayStore) ListMessages(guildID string, after time.Time) []protocol.MessageEnvelope {
	s.mu.RLock()
	defer s.mu.RUnlock()
	all := s.messages[guildID]
	if after.IsZero() {
		out := make([]protocol.MessageEnvelope, len(all))
		copy(out, all)
		return out
	}
	var out []protocol.MessageEnvelope
	for _, m := range all {
		if m.Timestamp.After(after) {
			out = append(out, m)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// DMs (in-memory)
// ---------------------------------------------------------------------------

func (s *RelayStore) StoreDMMessage(senderPub, recipientPub, ciphertextB64 string, messageType int) (*protocol.DMMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if messageType == 0 {
		messageType = 2
	}
	msg := protocol.DMMessage{
		ID:            uuid.New().String(),
		SenderPub:     senderPub,
		RecipientPub:  recipientPub,
		CiphertextB64: ciphertextB64,
		MessageType:   messageType,
		Timestamp:     time.Now(),
	}
	key := dmKey(senderPub, recipientPub)
	s.dms[key] = append(s.dms[key], msg)
	return &msg, nil
}

func (s *RelayStore) ListDMMessages(pub1, pub2 string, after time.Time) []protocol.DMMessage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	key := dmKey(pub1, pub2)
	all := s.dms[key]
	if after.IsZero() {
		out := make([]protocol.DMMessage, len(all))
		copy(out, all)
		return out
	}
	var out []protocol.DMMessage
	for _, m := range all {
		if m.Timestamp.After(after) {
			out = append(out, m)
		}
	}
	return out
}

func (s *RelayStore) ListDMConversations(pubKey string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := map[string]bool{}
	for k, msgs := range s.dms {
		for _, m := range msgs {
			if m.SenderPub == pubKey && !seen[m.RecipientPub] {
				seen[m.RecipientPub] = true
			} else if m.RecipientPub == pubKey && !seen[m.SenderPub] {
				seen[m.SenderPub] = true
			}
		}
		_ = k
	}
	out := make([]string, 0, len(seen))
	for peer := range seen {
		out = append(out, peer)
	}
	return out
}

func dmKey(a, b string) string {
	if a < b {
		return a + "|" + b
	}
	return b + "|" + a
}

// ---------------------------------------------------------------------------
// Signal Pre-Keys (in-memory)
// ---------------------------------------------------------------------------

func (s *RelayStore) StoreSignalPreKeyBundle(b SignalPreKeyBundle) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signalBundles[b.PubKey] = b
	return nil
}

func (s *RelayStore) StoreSignalOneTimePreKeys(pubKey string, keys []SignalOneTimePreKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signalOTKs[pubKey] = append(s.signalOTKs[pubKey], keys...)
	return nil
}

func (s *RelayStore) GetSignalPreKeyBundle(pubKey string) (*SignalPreKeyBundle, *SignalOneTimePreKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.signalBundles[pubKey]
	if !ok {
		return nil, nil, fmt.Errorf("no bundle")
	}
	var otk *SignalOneTimePreKey
	if otks := s.signalOTKs[pubKey]; len(otks) > 0 {
		otk = &otks[0]
		s.signalOTKs[pubKey] = otks[1:]
	}
	return &b, otk, nil
}

func (s *RelayStore) SetGuildMemberAvatar(guildID, memberPub, encryptedAvatarB64 string) error {
	return nil
}

func (s *RelayStore) GetGuildMemberAvatars(guildID string) ([]GuildMemberAvatar, error) {
	return nil, nil
}

// --- State Blobs (in-memory) ---

func (s *RelayStore) SetStateBlob(guildID string, epoch int, encryptedBlobB64 string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stateBlobs[guildID] = stateBlob{epoch: epoch, encryptedBlobB64: encryptedBlobB64}
	return nil
}

func (s *RelayStore) GetStateBlob(guildID string) (int, string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.stateBlobs[guildID]
	if !ok {
		return 0, "", fmt.Errorf("no state blob for guild %s", guildID)
	}
	return b.epoch, b.encryptedBlobB64, nil
}

// --- Sealed Keys V2 (in-memory) ---

func (s *RelayStore) StoreKeysV2(guildID string, keys []protocol.SealedKeyV2) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keysV2[guildID] == nil {
		s.keysV2[guildID] = make(map[string][]protocol.SealedKeyV2)
	}
	for _, k := range keys {
		// Append new epoch keys; replace existing keys for the same epoch.
		existing := s.keysV2[guildID][k.RecipientHash]
		replaced := false
		for i, e := range existing {
			if e.Epoch == k.Epoch {
				existing[i] = k
				replaced = true
				break
			}
		}
		if !replaced {
			existing = append(existing, k)
		}
		s.keysV2[guildID][k.RecipientHash] = existing
	}
	return nil
}

func (s *RelayStore) GetKeysV2(guildID, recipientHash string) ([]protocol.SealedKeyV2, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if m := s.keysV2[guildID]; m != nil {
		keys := m[recipientHash]
		out := make([]protocol.SealedKeyV2, len(keys))
		copy(out, keys)
		return out, nil
	}
	return nil, nil
}

// --- Nullifier tracking (in-memory) ---

func (s *RelayStore) RecordNullifier(guildID, nullifier, nullifierScope string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := nullifier + "|" + nullifierScope + "|" + guildID
	s.nullifiers[key]++
	return s.nullifiers[key], nil
}

func (s *RelayStore) CheckNullifierRate(guildID, nullifier, nullifierScope string) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	key := nullifier + "|" + nullifierScope + "|" + guildID
	return s.nullifiers[key], nil
}

// --- User Guilds Blob (in-memory) ---

func (s *RelayStore) SetUserGuildsBlob(pubKeyHash, encryptedBlobB64 string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.guildsBlobs[pubKeyHash] = encryptedBlobB64
	return nil
}

func (s *RelayStore) GetUserGuildsBlob(pubKeyHash string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	blob, ok := s.guildsBlobs[pubKeyHash]
	if !ok {
		return "", fmt.Errorf("no guilds blob for user")
	}
	return blob, nil
}
