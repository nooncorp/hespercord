// Package protocol defines the shared wire types used by both the angelcord
// server and client. These are the JSON structures that flow over the REST API.
package protocol

import (
	"encoding/json"
	"time"
)

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

type RegisterRequest struct {
	Name               string `json:"name"`
	PubKey             string `json:"pub_key"`              // base64 Ed25519 public key
	IdentityCommitment string `json:"identity_commitment"`  // hex Poseidon commitment for ZK sealed sender
}

type User struct {
	Name               string `json:"name"`
	PubKey             string `json:"pub_key"`
	IdentityCommitment string `json:"identity_commitment,omitempty"` // hex Poseidon commitment for ZK sealed sender
}

// ---------------------------------------------------------------------------
// Guilds
// ---------------------------------------------------------------------------

type CreateGuildRequest struct {
	Name string `json:"name"`
}

type GuildResponse struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	OwnerPub string `json:"owner_pub"`
}

// ---------------------------------------------------------------------------
// Members / Invite
// ---------------------------------------------------------------------------

type InviteRequest struct {
	InviteePubKey string `json:"invitee_pub_key"`
}

// ---------------------------------------------------------------------------
// Messages (server-side record — ciphertext only)
// ---------------------------------------------------------------------------

type SendMessageRequest struct {
	CiphertextB64 string `json:"ciphertext_b64"`
}

type MessageEnvelope struct {
	ID            string    `json:"id"`
	GuildID       string    `json:"guild_id"`
	CiphertextB64 string    `json:"ciphertext_b64"`
	Timestamp     time.Time `json:"timestamp"`
}

// MessageInner is the JSON structure that the client encrypts before sending.
// The server never sees this — it only exists inside the ciphertext blob.
type MessageInner struct {
	SenderPub string `json:"sender_pub"` // Ed25519 pubkey of sender
	ChannelID string `json:"channel_id"`
	Content   string `json:"content"`
	Seq       uint64 `json:"seq"`
	Sig       string `json:"sig"`   // base64 Ed25519 signature of (sender_pub + channel_id + content + seq)
	Epoch     int    `json:"epoch"` // guild key epoch — clients use this to pick the correct decryption key
}

// ---------------------------------------------------------------------------
// DM messages (Signal Protocol encrypted blobs)
// ---------------------------------------------------------------------------

type DMMessage struct {
	ID            string    `json:"id"`
	SenderPub     string    `json:"sender_pub"`
	RecipientPub  string    `json:"recipient_pub"`
	CiphertextB64 string    `json:"ciphertext_b64"`
	MessageType   int       `json:"message_type"`
	Timestamp     time.Time `json:"timestamp"`
}

// ---------------------------------------------------------------------------
// Encrypted Guild State
// ---------------------------------------------------------------------------

// UpdateStateRequest is sent by clients to update the guild's encrypted state
// and Merkle root atomically. The server verifies the sender's proof against
// the current root before accepting the update.
type UpdateStateRequest struct {
	NewRootHex       string           `json:"new_root_hex"`       // new Poseidon Merkle root (hex)
	NewEpoch         int              `json:"new_epoch"`          // must be current_epoch + 1
	EncryptedBlobB64 string           `json:"encrypted_blob_b64"` // encrypted GuildStateBlob
	SealedKeys       []SealedKeyV2    `json:"sealed_keys"`        // guild keys sealed for members (hashed recipients)
	Proof            json.RawMessage  `json:"proof"`              // sender's MembershipProof against current root
}

// SealedKeyV2 uses a Poseidon hash of the recipient instead of the plaintext
// pubkey, preventing the server from enumerating guild members.
type SealedKeyV2 struct {
	RecipientHash string `json:"recipient_hash"` // hex Poseidon(guild_id, recipient_pub)
	SealedKeyB64  string `json:"sealed_key_b64"`
	SealerPub     string `json:"sealer_pub"` // Ed25519 pub of sealer (for ECDH unseal)
	Epoch         int    `json:"epoch"`
}

// GuildStateResponse is returned when a client fetches the encrypted state blob.
type GuildStateResponse struct {
	GuildID          string `json:"guild_id"`
	Epoch            int    `json:"epoch"`
	RootHex          string `json:"root_hex"`
	EncryptedBlobB64 string `json:"encrypted_blob_b64"`
}

// ---------------------------------------------------------------------------
// Sealed Sender (ZK membership proof replacing X-PubKey + X-Membership-Proof)
// ---------------------------------------------------------------------------

// SealedSenderProof is the payload for the X-Sealed-Sender HTTP header on
// guild endpoints. It replaces the plaintext X-PubKey + X-Membership-Proof
// pair, hiding sender identity from the server.
//
// The proof is a Groth16 proof over BN254 generated by the client using the
// sealed_sender circuit. The server verifies it against the stored Merkle root
// without learning which member sent the request.
type SealedSenderProof struct {
	// Groth16 proof in snarkjs JSON format.
	Proof json.RawMessage `json:"proof"`

	// Public signals in circuit order: [nullifier, root, guildId, nullifierScope].
	PublicSignals []string `json:"public_signals"`

	// Extracted public values (also verifiable from PublicSignals).
	Nullifier      string `json:"nullifier"`       // hex big.Int
	NullifierScope string `json:"nullifier_scope"` // hex big.Int
	GuildID        string `json:"guild_id"`
	Epoch          int    `json:"epoch"` // Merkle root epoch this proof was built against
}

// ---------------------------------------------------------------------------
// Generic error response
// ---------------------------------------------------------------------------

type ErrorResponse struct {
	Error string `json:"error"`
}
