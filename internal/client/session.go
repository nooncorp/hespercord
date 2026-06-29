package client

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"time"

	"github.com/anthropic/angelcord/internal/crypto"
	"github.com/anthropic/angelcord/internal/merkle"
	"github.com/anthropic/angelcord/internal/protocol"
	"github.com/anthropic/angelcord/internal/zkprove"
	"golang.org/x/crypto/curve25519"
)

// sealedProofEntry caches a sealed sender proof with its time bucket and epoch.
type sealedProofEntry struct {
	proofB64 string
	bucket   int64
	epoch    int
}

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

	// merkleTrees[guildID] = precomputed Poseidon Merkle tree (commitment-based).
	merkleTrees map[string]*merkle.PoseidonMerkleTree

	// guildMembers[guildID] = current member list (for tree rebuilding)
	guildMembers map[string][]string

	// guildEpochs[guildID] = current epoch
	guildEpochs map[string]int

	// commitmentsByPub[pubKeyB64] = hex identity commitment for Merkle trees
	commitmentsByPub map[string]string

	// sealedProofCache caches sealed sender proofs by guildID with time-bucket expiry.
	sealedProofCache map[string]*sealedProofEntry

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

	// Register with ZK identity commitment.
	tempClient := NewHTTPClient(serverURL, nil)
	user, err := tempClient.RegisterWithCommitment(name, id.PubKeyBase64(), id.ZKCommitmentHex())
	if err != nil {
		return nil, fmt.Errorf("register: %w", err)
	}

	httpClient := NewHTTPClient(serverURL, id)

	// Seed own commitment into the local cache.
	commitmentsByPub := make(map[string]string)
	if hex := id.ZKCommitmentHex(); hex != "" {
		commitmentsByPub[id.PubKeyBase64()] = hex
	}

	return &Session{
		Identity:         id,
		HTTP:             httpClient,
		User:             user,
		guildKeys:        make(map[string][]byte),
		guildKeysByEpoch: make(map[string]map[int][]byte),
		merkleTrees:      make(map[string]*merkle.PoseidonMerkleTree),
		guildMembers:     make(map[string][]string),
		guildEpochs:      make(map[string]int),
		commitmentsByPub: commitmentsByPub,
		sealedProofCache: make(map[string]*sealedProofEntry),
		seqCounters:      make(map[string]uint64),
		peerSeq:          make(map[string]map[string]uint64),
		decryptedCache:   make(map[string]*DecryptedMessage),
	}, nil
}

// PubKeyB64 returns this session's base64-encoded Ed25519 public key.
func (s *Session) PubKeyB64() string {
	return s.Identity.PubKeyBase64()
}

// GuildKey returns the current guild key for the given guild, or nil if not available.
// Exported for testing purposes.
func (s *Session) GuildKey(guildID string) []byte {
	return s.guildKeys[guildID]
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
	s.refreshSealedSenderProof(g.ID)
	s.updateGuildsBlob() // best-effort
	return g, nil
}

// InviteMember invites a member and seals the guild key for them.
func (s *Session) InviteMember(guildID, inviteePubB64 string) error {
	guildKey, ok := s.guildKeys[guildID]
	if !ok {
		return fmt.Errorf("no guild key for guild %s", guildID)
	}

	// Fetch commitment for invitee so we can build the tree.
	s.fetchAndCacheCommitments()

	// Update encrypted state with new member.
	members := append(s.guildMembers[guildID], inviteePubB64)
	s.guildMembers[guildID] = members
	epoch := s.guildEpochs[guildID]
	newEpoch := epoch + 1

	// Generate proof for ourselves against the current tree.
	var proofJSON json.RawMessage
	if proof, err := s.GenerateProof(guildID); err == nil {
		proofJSON, _ = json.Marshal(proof)
	}

	if err := s.uploadState(guildID, members, guildKey, newEpoch, proofJSON); err != nil {
		return fmt.Errorf("upload state: %w", err)
	}
	s.guildEpochs[guildID] = newEpoch
	s.refreshProofHeader(guildID)
	s.refreshSealedSenderProof(guildID)
	s.updateGuildsBlob() // best-effort

	return nil
}

// KickMember removes a member with full key rotation.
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
	if proof, err := s.GenerateProof(guildID); err == nil {
		proofJSON, _ = json.Marshal(proof)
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
	s.refreshSealedSenderProof(guildID)
	s.updateGuildsBlob() // best-effort

	return nil
}

// SyncGuildKey downloads and decrypts guild keys via commitment-based
// Poseidon hash lookup.
func (s *Session) SyncGuildKey(guildID string) error {
	if _, ok := s.guildKeys[guildID]; ok {
		s.syncKeys(guildID)
		return nil
	}

	s.syncKeys(guildID)

	if _, ok := s.guildKeys[guildID]; !ok {
		return fmt.Errorf("no sealed keys available for guild %s", guildID)
	}
	return nil
}

// fetchKeysForHash fetches sealed keys by recipient hash, unseals them,
// and stores them in the session's key maps.
func (s *Session) fetchKeysForHash(guildID, hashHex string) {
	if hashHex == "" {
		return
	}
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
		// Keep the highest-epoch key as the current key.
		if _, ok := s.guildKeys[guildID]; !ok || k.Epoch >= s.guildEpochs[guildID] {
			s.guildKeys[guildID] = guildKey
			s.guildEpochs[guildID] = k.Epoch
		}
	}
}

// syncKeys fetches sealed keys using the commitment-based recipient hash,
// unseals them, populates guildKeysByEpoch, and rebuilds the Merkle tree from
// the state blob.
func (s *Session) syncKeys(guildID string) {
	// Fetch sealed keys via commitment-based recipient hash.
	if s.Identity.ZKCommitment != nil {
		if h, err := merkle.LeafHash(guildID, s.Identity.ZKCommitment); err == nil {
			s.fetchKeysForHash(guildID, fmt.Sprintf("%x", h))
		}
	}

	// Need at least one key to decrypt the state blob.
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
		Members     []string          `json:"members"`
		Epoch       int               `json:"epoch"`
		Commitments map[string]string `json:"commitments,omitempty"`
	}
	if err := json.Unmarshal(blobJSON, &blob); err != nil {
		return
	}

	s.guildMembers[guildID] = blob.Members

	// Populate commitment cache from blob.
	for pub, comm := range blob.Commitments {
		if comm != "" {
			s.commitmentsByPub[pub] = comm
		}
	}

	s.guildEpochs[guildID] = stateResp.Epoch

	// Build commitment-based tree. Fail silently if commitments unavailable.
	s.buildAndStoreTree(guildID, blob.Members)

	s.refreshProofHeader(guildID)
	s.refreshSealedSenderProof(guildID)
}

// ---------------------------------------------------------------------------
// Poseidon Merkle State Management
// ---------------------------------------------------------------------------

// buildAndStoreTree builds and stores the commitment-based Merkle tree for a guild.
// Requires all members to have identity commitments.
func (s *Session) buildAndStoreTree(guildID string, members []string) {
	commitments, ok := s.buildCommitmentsForMembers(members)
	if !ok {
		return
	}
	tree, err := merkle.BuildTree(guildID, commitments)
	if err == nil {
		s.merkleTrees[guildID] = tree
	}
}

// buildCommitmentsForMembers resolves identity commitments for all members.
// Returns the commitment slice and true only if every member has a commitment.
func (s *Session) buildCommitmentsForMembers(members []string) ([]*big.Int, bool) {
	result := make([]*big.Int, len(members))
	for i, m := range members {
		hexStr, ok := s.commitmentsByPub[m]
		if !ok || hexStr == "" {
			return nil, false
		}
		c := new(big.Int)
		if _, ok := c.SetString(hexStr, 16); !ok {
			return nil, false
		}
		result[i] = c
	}
	return result, true
}

// fetchAndCacheCommitments fetches all registered users from the server and
// populates s.commitmentsByPub with their identity commitments.
func (s *Session) fetchAndCacheCommitments() {
	users, err := s.HTTP.ListUsers()
	if err != nil {
		return
	}
	for _, u := range users {
		if u.IdentityCommitment != "" {
			s.commitmentsByPub[u.PubKey] = u.IdentityCommitment
		}
	}
}

// uploadState encrypts the guild state blob, builds the Poseidon Merkle tree,
// seals keys for all members (hashed), and posts the update-state request.
//
// The tree is always commitment-based. The stored root is the depth-20
// extended root compatible with the ZK circuit. Keys are sealed using
// commitment-based recipient hashes.
func (s *Session) uploadState(guildID string, members []string, guildKey []byte, epoch int, proofJSON json.RawMessage) error {
	commitments, allHaveCommitments := s.buildCommitmentsForMembers(members)
	if !allHaveCommitments {
		return fmt.Errorf("not all members have identity commitments")
	}

	tree, err := merkle.BuildTree(guildID, commitments)
	if err != nil {
		return fmt.Errorf("build Merkle tree: %w", err)
	}
	extendedRoot := merkle.ExtendRoot(tree.Root, tree.NaturalDepth())
	newRootHex := fmt.Sprintf("%x", extendedRoot)
	s.merkleTrees[guildID] = tree

	// Encrypt the state blob (include commitments for web clients).
	commitmentMap := make(map[string]string, len(members))
	for i, m := range members {
		commitmentMap[m] = commitments[i].Text(16)
	}
	stateBlob := map[string]any{
		"members":         members,
		"epoch":           epoch,
		"guild_key_epoch": epoch,
		"commitments":     commitmentMap,
	}

	blobJSON, err := json.Marshal(stateBlob)
	if err != nil {
		return fmt.Errorf("marshal state blob: %w", err)
	}
	encryptedBlob, err := crypto.EncryptMessage(guildKey, blobJSON)
	if err != nil {
		return fmt.Errorf("encrypt state blob: %w", err)
	}

	// Seal guild key for each member using commitment-based recipient hash.
	var sealedKeys []protocol.SealedKeyV2
	for i, memberPub := range members {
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

		recipientHash, err := merkle.LeafHash(guildID, commitments[i])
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
		NewRootHex:       newRootHex,
		NewEpoch:         epoch,
		EncryptedBlobB64: base64.StdEncoding.EncodeToString(encryptedBlob),
		SealedKeys:       sealedKeys,
		Proof:            proofJSON,
	}

	return s.HTTP.UpdateState(guildID, req)
}

// storeKeyForEpoch records a guild key indexed by epoch for future decryption.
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
// in the given guild. Always generates an extended (depth 20) commitment-based
// proof mapped into the MembershipProof format with identity commitment.
func (s *Session) GenerateProof(guildID string) (*merkle.MembershipProof, error) {
	tree := s.merkleTrees[guildID]
	if tree == nil {
		return nil, fmt.Errorf("no Merkle tree for guild %s", guildID)
	}
	if s.Identity.ZKCommitment == nil {
		return nil, fmt.Errorf("no ZK identity")
	}
	epoch := s.guildEpochs[guildID]

	proof, err := merkle.ProveExtended(tree, guildID, s.Identity.ZKCommitment, epoch)
	if err != nil {
		return nil, fmt.Errorf("generate proof: %w", err)
	}
	// Set MemberPub for auth binding (server checks this matches the authenticated user).
	proof.MemberPub = s.PubKeyB64()
	return proof, nil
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

// generateSealedSenderProof generates a ZK proof of guild membership and
// returns it as a base64-encoded JSON string suitable for X-Sealed-Sender.
func (s *Session) generateSealedSenderProof(guildID string) (string, error) {
	tree := s.merkleTrees[guildID]
	if tree == nil {
		return "", fmt.Errorf("no tree for guild %s", guildID)
	}
	if s.Identity.ZKSecret == nil || s.Identity.ZKCommitment == nil {
		return "", fmt.Errorf("no ZK identity")
	}

	epoch := s.guildEpochs[guildID]
	ssp, err := zkprove.GenerateSealedSenderProof(
		s.Identity.ZKSecret,
		tree,
		guildID,
		s.Identity.ZKCommitment,
		epoch,
		"", "", // use default paths
	)
	if err != nil {
		return "", fmt.Errorf("generate sealed sender proof: %w", err)
	}

	proofJSON, err := json.Marshal(ssp)
	if err != nil {
		return "", fmt.Errorf("marshal proof: %w", err)
	}
	return base64.StdEncoding.EncodeToString(proofJSON), nil
}

// refreshSealedSenderProof checks the proof cache and regenerates the sealed
// sender proof if expired or missing. Falls back silently to legacy auth
// if snarkjs is not available.
func (s *Session) refreshSealedSenderProof(guildID string) {
	if !zkprove.IsAvailable() {
		return
	}

	now := time.Now().Unix()
	currentBucket := crypto.TimeBucket(now, crypto.DefaultBucketDuration)
	currentEpoch := s.guildEpochs[guildID]

	if cached, ok := s.sealedProofCache[guildID]; ok && cached.bucket == currentBucket && cached.epoch == currentEpoch {
		s.HTTP.SetSealedSenderProof(cached.proofB64)
		return
	}

	proofB64, err := s.generateSealedSenderProof(guildID)
	if err != nil {
		// Clear any stale proof so we fall back to legacy auth.
		s.HTTP.SetSealedSenderProof("")
		return
	}

	s.sealedProofCache[guildID] = &sealedProofEntry{
		proofB64: proofB64,
		bucket:   currentBucket,
		epoch:    currentEpoch,
	}
	s.HTTP.SetSealedSenderProof(proofB64)
}

// ---------------------------------------------------------------------------
// Messaging
// ---------------------------------------------------------------------------

// SendMessage signs, encrypts, and sends a message.
func (s *Session) SendMessage(guildID, channelID, content string) error {
	if err := s.SyncGuildKey(guildID); err != nil {
		return fmt.Errorf("sync key: %w", err)
	}
	s.refreshSealedSenderProof(guildID)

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
	s.refreshSealedSenderProof(guildID)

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
