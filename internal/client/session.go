package client

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/anthropic/angelcord/internal/crypto"
	"github.com/anthropic/angelcord/internal/merkle"
	"github.com/anthropic/angelcord/internal/protocol"
	"golang.org/x/crypto/curve25519"
)

// Session is the client-side orchestrator. It holds a single user's Ed25519
// identity, guild keys, and an HTTP client. All encryption and decryption
// happens here -- the server never sees plaintext.
type Session struct {
	Identity *crypto.Identity
	HTTP     *HTTPClient
	User     *protocol.User

	// guildKeys[guildID] = 32-byte symmetric guild key
	guildKeys map[string][]byte

	// guildKeysByEpoch[guildID][epoch] = guild key for that epoch
	guildKeysByEpoch map[string]map[int][]byte

	// merkleTrees[guildID] = precomputed Poseidon Merkle tree
	merkleTrees map[string]*merkle.PoseidonMerkleTree

	// guildMembers[guildID] = current member list (for tree rebuilding)
	guildMembers map[string][]string

	// guildEpochs[guildID] = current epoch
	guildEpochs map[string]int

	// seqCounters[guildID] = next sequence number for sending
	seqCounters map[string]uint64

	// peerSeq[guildID][senderPub] = last seen seq from that sender
	peerSeq map[string]map[string]uint64

	// decryptedCache[messageID] = already-decrypted result (avoids re-processing)
	decryptedCache map[string]*DecryptedMessage
}

// NewSession generates a fresh Ed25519 identity, registers with the server,
// and returns a ready-to-use Session.
func NewSession(name, serverURL string) (*Session, error) {
	id, err := crypto.GenerateIdentity()
	if err != nil {
		return nil, fmt.Errorf("generate identity: %w", err)
	}

	tempClient := NewHTTPClient(serverURL, nil)
	user, err := tempClient.Register(name, id.PubKeyBase64())
	if err != nil {
		return nil, fmt.Errorf("register: %w", err)
	}

	httpClient := NewHTTPClient(serverURL, id)

	return &Session{
		Identity:         id,
		HTTP:             httpClient,
		User:             user,
		guildKeys:        make(map[string][]byte),
		guildKeysByEpoch: make(map[string]map[int][]byte),
		merkleTrees:      make(map[string]*merkle.PoseidonMerkleTree),
		guildMembers:     make(map[string][]string),
		guildEpochs:      make(map[string]int),
		seqCounters:      make(map[string]uint64),
		peerSeq:          make(map[string]map[string]uint64),
		decryptedCache:   make(map[string]*DecryptedMessage),
	}, nil
}

// PubKeyB64 returns this session's base64-encoded Ed25519 public key.
func (s *Session) PubKeyB64() string {
	return s.Identity.PubKeyBase64()
}

// ---------------------------------------------------------------------------
// Guild creation + key setup
// ---------------------------------------------------------------------------

// CreateGuild creates a guild and generates a guild key. Uploads the sealed
// key for ourselves, then initializes the encrypted state and Merkle root.
func (s *Session) CreateGuild(name string) (*protocol.GuildResponse, error) {
	g, err := s.HTTP.CreateGuild(name)
	if err != nil {
		return nil, err
	}

	guildKey, err := crypto.GenerateGuildKey()
	if err != nil {
		return nil, fmt.Errorf("generate guild key: %w", err)
	}

	s.guildKeys[g.ID] = guildKey
	s.storeKeyForEpoch(g.ID, 1, guildKey)

	// Initialize encrypted state + Merkle root.
	members := []string{s.PubKeyB64()}
	s.guildMembers[g.ID] = members
	s.guildEpochs[g.ID] = 1

	if err := s.uploadState(g.ID, members, guildKey, 1, nil); err != nil {
		return nil, fmt.Errorf("init state: %w", err)
	}

	s.refreshProofHeader(g.ID)
	s.updateGuildsBlob() // best-effort
	return g, nil
}

// InviteMember invites a member and seals the guild key for them.
// Also updates the encrypted state blob and Merkle root to include
// the new member.
func (s *Session) InviteMember(guildID, inviteePubB64 string) error {
	guildKey, ok := s.guildKeys[guildID]
	if !ok {
		return fmt.Errorf("no guild key for guild %s", guildID)
	}

	// Update encrypted state with new member.
	members := append(s.guildMembers[guildID], inviteePubB64)
	s.guildMembers[guildID] = members
	epoch := s.guildEpochs[guildID]
	newEpoch := epoch + 1

	// Generate proof for ourselves against the current tree.
	var proofJSON json.RawMessage
	if tree := s.merkleTrees[guildID]; tree != nil {
		proof, err := merkle.Prove(tree, guildID, s.PubKeyB64(), epoch)
		if err == nil {
			proofJSON, _ = json.Marshal(proof)
		}
	}

	if err := s.uploadState(guildID, members, guildKey, newEpoch, proofJSON); err != nil {
		return fmt.Errorf("upload state: %w", err)
	}
	s.guildEpochs[guildID] = newEpoch
	s.refreshProofHeader(guildID)
	s.updateGuildsBlob() // best-effort

	return nil
}

// KickMember removes a member with full key rotation:
// 1. Remove target from local member list
// 2. Generate new guild key
// 3. Build new Merkle tree (without kicked member)
// 4. Seal new key for remaining members
// 5. Upload new state with proof against current tree
// 6. Also call legacy kick endpoint (removed in Step 7)
func (s *Session) KickMember(guildID, targetPubB64 string) error {
	// Remove target from local member list.
	oldMembers := s.guildMembers[guildID]
	var newMembers []string
	for _, m := range oldMembers {
		if m != targetPubB64 {
			newMembers = append(newMembers, m)
		}
	}
	if len(newMembers) == len(oldMembers) {
		return fmt.Errorf("target %s is not a member", targetPubB64)
	}
	s.guildMembers[guildID] = newMembers

	// Generate new guild key.
	newKey, err := crypto.GenerateGuildKey()
	if err != nil {
		return fmt.Errorf("generate new guild key: %w", err)
	}

	currentEpoch := s.guildEpochs[guildID]
	newEpoch := currentEpoch + 1

	// Generate proof for ourselves against the CURRENT tree (pre-kick).
	var proofJSON json.RawMessage
	if tree := s.merkleTrees[guildID]; tree != nil {
		proof, err := merkle.Prove(tree, guildID, s.PubKeyB64(), currentEpoch)
		if err == nil {
			proofJSON, _ = json.Marshal(proof)
		}
	}

	// Upload new state with the new key and new member list.
	if err := s.uploadState(guildID, newMembers, newKey, newEpoch, proofJSON); err != nil {
		return fmt.Errorf("upload rotated state: %w", err)
	}

	// Update local state.
	s.guildKeys[guildID] = newKey
	s.storeKeyForEpoch(guildID, newEpoch, newKey)
	s.guildEpochs[guildID] = newEpoch
	s.refreshProofHeader(guildID)
	s.updateGuildsBlob() // best-effort

	return nil
}

// SyncGuildKey downloads and decrypts guild keys via v2 (Poseidon hash).
func (s *Session) SyncGuildKey(guildID string) error {
	if _, ok := s.guildKeys[guildID]; ok {
		// Already have the current key; try to sync v2 epoch keys.
		s.syncV2Keys(guildID)
		return nil
	}

	s.syncV2Keys(guildID)

	if _, ok := s.guildKeys[guildID]; !ok {
		return fmt.Errorf("no sealed keys available for guild %s", guildID)
	}
	return nil
}

// syncV2Keys fetches sealed keys via v2 (Poseidon hash), unseals them,
// populates guildKeysByEpoch, and rebuilds the Merkle tree from the state blob.
func (s *Session) syncV2Keys(guildID string) {
	recipientHash, err := merkle.LeafHash(guildID, s.PubKeyB64())
	if err != nil {
		return
	}
	hashHex := fmt.Sprintf("%x", recipientHash)

	keys, err := s.HTTP.GetKeysV2(guildID, hashHex)
	if err != nil || len(keys) == 0 {
		return
	}

	for _, k := range keys {
		if k.SealerPub == "" {
			continue
		}
		sealerEdPub, err := crypto.PubKeyFromBase64(k.SealerPub)
		if err != nil {
			continue
		}
		sealerXPub, err := crypto.EdPublicToX25519(sealerEdPub)
		if err != nil {
			continue
		}
		sealedBytes, err := base64.StdEncoding.DecodeString(k.SealedKeyB64)
		if err != nil {
			continue
		}
		guildKey, err := crypto.UnsealKey(sealedBytes, s.Identity.XPriv, sealerXPub)
		if err != nil {
			continue
		}
		s.storeKeyForEpoch(guildID, k.Epoch, guildKey)

		// Set the current guild key to the highest epoch.
		if _, ok := s.guildKeys[guildID]; !ok || k.Epoch >= s.guildEpochs[guildID] {
			s.guildKeys[guildID] = guildKey
			s.guildEpochs[guildID] = k.Epoch
		}
	}

	// Fetch state blob to get member list and rebuild tree.
	guildKey := s.guildKeys[guildID]
	if guildKey == nil {
		return
	}

	stateResp, err := s.HTTP.GetState(guildID)
	if err != nil {
		return
	}
	encBlob, err := base64.StdEncoding.DecodeString(stateResp.EncryptedBlobB64)
	if err != nil {
		return
	}

	// Try to decrypt with each epoch key.
	var blobJSON []byte
	if pt, e := crypto.DecryptMessage(guildKey, encBlob); e == nil {
		blobJSON = pt
	} else {
		for _, key := range s.guildKeysByEpoch[guildID] {
			if pt, e := crypto.DecryptMessage(key, encBlob); e == nil {
				blobJSON = pt
				break
			}
		}
	}
	if blobJSON == nil {
		return
	}

	var blob struct {
		Members []string `json:"members"`
		Epoch   int      `json:"epoch"`
	}
	if err := json.Unmarshal(blobJSON, &blob); err != nil {
		return
	}

	s.guildMembers[guildID] = blob.Members
	tree, err := merkle.BuildTree(guildID, blob.Members)
	if err != nil {
		return
	}
	s.merkleTrees[guildID] = tree
	s.guildEpochs[guildID] = stateResp.Epoch
	s.refreshProofHeader(guildID)
}

// ---------------------------------------------------------------------------
// Poseidon Merkle State Management
// ---------------------------------------------------------------------------

// uploadState encrypts the guild state blob, builds the Poseidon Merkle tree,
// seals keys for all members (hashed), and posts the update-state request.
func (s *Session) uploadState(guildID string, members []string, guildKey []byte, epoch int, proofJSON json.RawMessage) error {
	// Build the Poseidon Merkle tree.
	tree, err := merkle.BuildTree(guildID, members)
	if err != nil {
		return fmt.Errorf("build Merkle tree: %w", err)
	}
	s.merkleTrees[guildID] = tree

	// Encrypt the state blob.
	stateBlob := map[string]any{
		"members":        members,
		"epoch":          epoch,
		"guild_key_epoch": epoch,
	}
	blobJSON, err := json.Marshal(stateBlob)
	if err != nil {
		return fmt.Errorf("marshal state blob: %w", err)
	}
	encryptedBlob, err := crypto.EncryptMessage(guildKey, blobJSON)
	if err != nil {
		return fmt.Errorf("encrypt state blob: %w", err)
	}

	// Seal guild key for each member (using Poseidon-hashed recipient).
	var sealedKeys []protocol.SealedKeyV2
	for _, memberPub := range members {
		memberEdPub, err := crypto.PubKeyFromBase64(memberPub)
		if err != nil {
			continue
		}
		memberXPub, err := crypto.EdPublicToX25519(memberEdPub)
		if err != nil {
			continue
		}
		sealed, err := crypto.SealKey(guildKey, s.Identity.XPriv, memberXPub)
		if err != nil {
			continue
		}
		recipientHash, err := merkle.LeafHash(guildID, memberPub)
		if err != nil {
			continue
		}
		sealedKeys = append(sealedKeys, protocol.SealedKeyV2{
			RecipientHash: fmt.Sprintf("%x", recipientHash),
			SealedKeyB64:  base64.StdEncoding.EncodeToString(sealed),
			SealerPub:     s.PubKeyB64(),
			Epoch:         epoch,
		})
	}

	req := protocol.UpdateStateRequest{
		NewRootHex:       fmt.Sprintf("%x", tree.Root),
		NewEpoch:         epoch,
		EncryptedBlobB64: base64.StdEncoding.EncodeToString(encryptedBlob),
		SealedKeys:       sealedKeys,
		Proof:            proofJSON,
	}

	return s.HTTP.UpdateState(guildID, req)
}

// storeKeyForEpoch records a guild key indexed by epoch for future decryption
// of messages encrypted with that epoch's key.
func (s *Session) storeKeyForEpoch(guildID string, epoch int, key []byte) {
	if s.guildKeysByEpoch[guildID] == nil {
		s.guildKeysByEpoch[guildID] = make(map[int][]byte)
	}
	s.guildKeysByEpoch[guildID][epoch] = key
}

// selfECDHKey derives a deterministic symmetric key from ECDH(xPriv, xPub).
func (s *Session) selfECDHKey() []byte {
	shared, _ := curve25519.X25519(s.Identity.XPriv[:], s.Identity.XPub[:])
	h := sha256.Sum256(shared)
	return h[:]
}

// updateGuildsBlob encrypts the current guild list and uploads it to the server.
func (s *Session) updateGuildsBlob() error {
	type guildEntry struct {
		GuildID string `json:"guild_id"`
		Epoch   int    `json:"epoch"`
	}
	var entries []guildEntry
	for guildID, epoch := range s.guildEpochs {
		entries = append(entries, guildEntry{GuildID: guildID, Epoch: epoch})
	}
	blob := map[string]any{"guilds": entries}
	blobJSON, err := json.Marshal(blob)
	if err != nil {
		return err
	}
	encrypted, err := crypto.EncryptMessage(s.selfECDHKey(), blobJSON)
	if err != nil {
		return err
	}
	return s.HTTP.PutGuildsBlob(base64.StdEncoding.EncodeToString(encrypted))
}

// LoadGuildsFromBlob downloads and decrypts the user's guild list blob.
// Returns a list of guild IDs the user belongs to.
func (s *Session) LoadGuildsFromBlob() ([]string, error) {
	blobB64, err := s.HTTP.GetGuildsBlob()
	if err != nil {
		return nil, err
	}
	encrypted, err := base64.StdEncoding.DecodeString(blobB64)
	if err != nil {
		return nil, fmt.Errorf("decode blob: %w", err)
	}
	plaintext, err := crypto.DecryptMessage(s.selfECDHKey(), encrypted)
	if err != nil {
		return nil, fmt.Errorf("decrypt blob: %w", err)
	}
	var blob struct {
		Guilds []struct {
			GuildID string `json:"guild_id"`
			Epoch   int    `json:"epoch"`
		} `json:"guilds"`
	}
	if err := json.Unmarshal(plaintext, &blob); err != nil {
		return nil, fmt.Errorf("parse blob: %w", err)
	}
	var guildIDs []string
	for _, g := range blob.Guilds {
		guildIDs = append(guildIDs, g.GuildID)
	}
	return guildIDs, nil
}

// GenerateProof generates a Merkle inclusion proof for this session's user
// in the given guild. Returns nil if no tree is available.
func (s *Session) GenerateProof(guildID string) (*merkle.MembershipProof, error) {
	tree := s.merkleTrees[guildID]
	if tree == nil {
		return nil, fmt.Errorf("no Merkle tree for guild %s", guildID)
	}
	epoch := s.guildEpochs[guildID]
	return merkle.Prove(tree, guildID, s.PubKeyB64(), epoch)
}

// refreshProofHeader regenerates the membership proof and sets it on the
// HTTP client for subsequent guild-scoped requests.
func (s *Session) refreshProofHeader(guildID string) {
	proof, err := s.GenerateProof(guildID)
	if err != nil {
		return
	}
	proofJSON, err := json.Marshal(proof)
	if err != nil {
		return
	}
	s.HTTP.SetMembershipProof(base64.StdEncoding.EncodeToString(proofJSON))
}

// ---------------------------------------------------------------------------
// Messaging
// ---------------------------------------------------------------------------

// SendMessage signs, encrypts, and sends a message.
func (s *Session) SendMessage(guildID, channelID, content string) error {
	if err := s.SyncGuildKey(guildID); err != nil {
		return fmt.Errorf("sync key: %w", err)
	}

	guildKey, ok := s.guildKeys[guildID]
	if !ok {
		return fmt.Errorf("no guild key for guild %s", guildID)
	}

	seq := s.seqCounters[guildID]
	s.seqCounters[guildID] = seq + 1

	sig := s.Identity.SignMessage(channelID, content, seq)

	inner := protocol.MessageInner{
		SenderPub: s.PubKeyB64(),
		ChannelID: channelID,
		Content:   content,
		Seq:       seq,
		Sig:       base64.StdEncoding.EncodeToString(sig),
		Epoch:     s.guildEpochs[guildID],
	}
	innerJSON, err := json.Marshal(inner)
	if err != nil {
		return err
	}

	ciphertext, err := crypto.EncryptMessage(guildKey, innerJSON)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}

	_, err = s.HTTP.SendMessage(guildID, protocol.SendMessageRequest{
		CiphertextB64: base64.StdEncoding.EncodeToString(ciphertext),
	})
	return err
}

// DecryptedMessage is a message after client-side decryption and verification.
type DecryptedMessage struct {
	ID        string
	SenderPub string
	ChannelID string
	Content   string
	Seq       uint64
	Timestamp time.Time
	Error     string
}

// ReadMessages fetches guild messages, decrypts them, and optionally filters
// by channel. Pass "" for channelID to return all channels.
func (s *Session) ReadMessages(guildID, channelID string) ([]DecryptedMessage, error) {
	if err := s.SyncGuildKey(guildID); err != nil {
		return nil, fmt.Errorf("sync key: %w", err)
	}

	envelopes, err := s.HTTP.GetMessages(guildID, time.Time{})
	if err != nil {
		return nil, fmt.Errorf("fetch messages: %w", err)
	}

	var result []DecryptedMessage
	for _, env := range envelopes {
		if cached, ok := s.decryptedCache[env.ID]; ok {
			if channelID == "" || cached.ChannelID == channelID {
				result = append(result, *cached)
			}
			continue
		}
		dm := s.decryptEnvelope(env)
		s.decryptedCache[env.ID] = &dm
		if channelID == "" || dm.ChannelID == channelID {
			result = append(result, dm)
		}
	}
	return result, nil
}

func (s *Session) decryptEnvelope(env protocol.MessageEnvelope) DecryptedMessage {
	dm := DecryptedMessage{
		ID:        env.ID,
		Timestamp: env.Timestamp,
	}

	ctBytes, err := base64.StdEncoding.DecodeString(env.CiphertextB64)
	if err != nil {
		dm.Error = "base64 decode: " + err.Error()
		return dm
	}

	// Try current guild key first, then iterate epoch keys.
	var plaintext []byte
	if guildKey, ok := s.guildKeys[env.GuildID]; ok {
		plaintext, err = crypto.DecryptMessage(guildKey, ctBytes)
	}
	if plaintext == nil {
		// Try all epoch keys.
		epochKeys := s.guildKeysByEpoch[env.GuildID]
		for _, key := range epochKeys {
			if pt, e := crypto.DecryptMessage(key, ctBytes); e == nil {
				plaintext = pt
				break
			}
		}
	}
	if plaintext == nil {
		dm.Error = "decrypt: no matching key"
		return dm
	}

	var inner protocol.MessageInner
	if err := json.Unmarshal(plaintext, &inner); err != nil {
		dm.Error = "parse envelope: " + err.Error()
		return dm
	}

	dm.SenderPub = inner.SenderPub

	senderEdPub, err := crypto.PubKeyFromBase64(inner.SenderPub)
	if err == nil {
		sigBytes, err := base64.StdEncoding.DecodeString(inner.Sig)
		if err != nil {
			dm.Error = "invalid sig encoding"
			return dm
		}
		payload := crypto.MessageSigningPayload(inner.SenderPub, inner.ChannelID, inner.Content, inner.Seq)
		if !crypto.VerifySignature(senderEdPub, payload, sigBytes) {
			dm.Error = "signature verification failed"
			return dm
		}
	}

	if s.peerSeq[env.GuildID] == nil {
		s.peerSeq[env.GuildID] = make(map[string]uint64)
	}
	lastSeq, seen := s.peerSeq[env.GuildID][inner.SenderPub]
	if seen && inner.Seq <= lastSeq {
		dm.Error = fmt.Sprintf("seq %d <= last seen %d (possible replay/reorder)", inner.Seq, lastSeq)
		return dm
	}
	s.peerSeq[env.GuildID][inner.SenderPub] = inner.Seq

	dm.ChannelID = inner.ChannelID
	dm.Content = inner.Content
	dm.Seq = inner.Seq
	return dm
}
