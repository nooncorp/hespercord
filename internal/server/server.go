package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/anthropic/angelcord/internal/crypto"
	"github.com/anthropic/angelcord/internal/guild"
	"github.com/anthropic/angelcord/internal/merkle"
	"github.com/anthropic/angelcord/internal/protocol"
	"github.com/anthropic/angelcord/internal/zkverify"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// NewRouter returns an http.Handler with all server API routes.
// It takes a GuildState (governance, swappable for Solana) and a DB
// (SQLite persistence for users, messages, sealed keys, DMs).
func NewRouter(gs guild.GuildState, store Storage, ws ...*WSHub) http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)
	r.Use(middleware.SetHeader("Content-Type", "application/json"))

	var hub *WSHub
	if len(ws) > 0 {
		hub = ws[0]
	}
	h := &handlers{gs: gs, store: store, ws: hub}

	r.Route("/api", func(r chi.Router) {
		r.Post("/register", h.register)

		r.Group(func(r chi.Router) {
			r.Use(AuthMiddleware)

			r.Get("/users", h.listUsers)

			r.Post("/guilds", h.createGuild)
			r.Get("/guilds/{guildID}", h.getGuild)

			r.Post("/guilds/{guildID}/invite", h.invite)
			r.Delete("/guilds/{guildID}/members/{pubkey}", h.kick)

			// Encrypted state + Poseidon Merkle proof endpoints (Phase 2+).
			r.Post("/guilds/{guildID}/state", h.updateState)
			r.Get("/guilds/{guildID}/state", h.getState)
			r.Get("/guilds/{guildID}/keys-v2", h.getKeysV2)

			r.Post("/guilds/{guildID}/avatars", h.uploadAvatar)
			r.Get("/guilds/{guildID}/avatars", h.getAvatars)

			// User guilds blob (encrypted guild list).
			r.Put("/me/guilds-blob", h.putGuildsBlob)
			r.Get("/me/guilds-blob", h.getGuildsBlob)

			r.Post("/guilds/{guildID}/messages", h.sendMessage)
			r.Get("/guilds/{guildID}/messages", h.getMessages)

			// DM endpoints
			r.Post("/dms/{pubkey}/messages", h.sendDM)
			r.Get("/dms/{pubkey}/messages", h.getDMs)
			r.Get("/dms", h.listDMConversations)

			// Signal pre-key endpoints
			r.Post("/signal/prekeys", h.uploadPreKeys)
			r.Get("/signal/prekeys/{pubkey}", h.getPreKeys)
		})
	})

	return r
}

// Storage abstracts the persistence layer so the server works
// with both the in-memory RelayStore (tests/CLI) and SQLite DB.
type Storage interface {
	RegisterUser(name, pubKey string) *protocol.User
	RegisterUserWithCommitment(name, pubKey, identityCommitment string) *protocol.User
	UserExists(pubKey string) bool
	ListUsers() []protocol.User
	StoreMessage(guildID, ciphertextB64 string) (*protocol.MessageEnvelope, error)
	ListMessages(guildID string, after time.Time) []protocol.MessageEnvelope
	StoreDMMessage(senderPub, recipientPub, ciphertextB64 string, messageType int) (*protocol.DMMessage, error)
	ListDMMessages(pub1, pub2 string, after time.Time) []protocol.DMMessage
	ListDMConversations(pubKey string) []string
	StoreSignalPreKeyBundle(b SignalPreKeyBundle) error
	StoreSignalOneTimePreKeys(pubKey string, keys []SignalOneTimePreKey) error
	GetSignalPreKeyBundle(pubKey string) (*SignalPreKeyBundle, *SignalOneTimePreKey, error)

	SetGuildMemberAvatar(guildID, memberPub, encryptedAvatarB64 string) error
	GetGuildMemberAvatars(guildID string) ([]GuildMemberAvatar, error)

	// Encrypted state blob (opaque to server).
	SetStateBlob(guildID string, epoch int, encryptedBlobB64 string) error
	GetStateBlob(guildID string) (epoch int, encryptedBlobB64 string, err error)

	// Sealed keys v2 (Poseidon-hashed recipient).
	StoreKeysV2(guildID string, keys []protocol.SealedKeyV2) error
	GetKeysV2(guildID, recipientHash string) ([]protocol.SealedKeyV2, error)

	// User guilds blob (encrypted, opaque).
	SetUserGuildsBlob(pubKeyHash, encryptedBlobB64 string) error
	GetUserGuildsBlob(pubKeyHash string) (string, error)

	// Nullifier tracking for sealed sender rate limiting.
	RecordNullifier(guildID, nullifier, nullifierScope string) (int, error)
	CheckNullifierRate(guildID, nullifier, nullifierScope string) (int, error)

	// Identity commitment lookup (for V2 proof verification).
	GetIdentityCommitment(pubKey string) (string, error)
}

type GuildMemberAvatar struct {
	MemberPub          string `json:"member_pub"`
	EncryptedAvatarB64 string `json:"encrypted_avatar_b64"`
}

type handlers struct {
	gs    guild.GuildState
	store Storage
	ws    *WSHub
}

// ---------------------------------------------------------------------------
// JSON helpers
// ---------------------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, protocol.ErrorResponse{Error: msg})
}

func decodeBody(r *http.Request, dst any) error {
	defer r.Body.Close()
	return json.NewDecoder(r.Body).Decode(dst)
}

// ---------------------------------------------------------------------------
// Dual-mode membership verification
// ---------------------------------------------------------------------------

// checkMembership verifies guild membership via Poseidon Merkle proof.
// Supports both V1 proofs (pubkey-based leaves) and V2 proofs
// (commitment-based leaves, identified by identity_commitment in the proof).
// For V2 proofs, the claimed commitment is verified against the registered
// commitment for the authenticated pubkey.
func (h *handlers) checkMembership(guildID, pubKey string, r *http.Request) bool {
	proofB64 := r.Header.Get("X-Membership-Proof")
	if proofB64 == "" {
		return false
	}
	proofJSON, err := base64.StdEncoding.DecodeString(proofB64)
	if err != nil {
		return false
	}
	var proof merkle.MembershipProof
	if err := json.Unmarshal(proofJSON, &proof); err != nil {
		return false
	}
	if proof.MemberPub != pubKey {
		return false
	}
	if proof.GuildID != guildID {
		return false
	}

	// For V2 proofs, verify the claimed commitment matches the registered one.
	if proof.IdentityCommitmentHex != "" {
		storedCommitment, err := h.store.GetIdentityCommitment(pubKey)
		if err != nil || storedCommitment == "" {
			return false
		}
		if storedCommitment != proof.IdentityCommitmentHex {
			return false
		}
	}

	rootBytes, epoch, err := h.gs.GetMemberRoot(guildID)
	if err != nil || rootBytes == nil {
		return false
	}
	if proof.Epoch != epoch {
		return false
	}
	root := merkle.RootFromBytes(rootBytes)
	valid, verifyErr := merkle.Verify(&proof, root)
	return verifyErr == nil && valid
}

// verifyProofFromJSON verifies a proof embedded as json.RawMessage (used in
// the update-state request body where the proof is inline, not in a header).
func (h *handlers) verifyProofFromJSON(guildID string, proofJSON json.RawMessage) (*merkle.MembershipProof, error) {
	var proof merkle.MembershipProof
	if err := json.Unmarshal(proofJSON, &proof); err != nil {
		return nil, fmt.Errorf("invalid proof: %w", err)
	}
	if proof.GuildID != guildID {
		return nil, fmt.Errorf("proof guild_id mismatch")
	}

	// For V2 proofs, verify the claimed commitment matches the registered one.
	if proof.IdentityCommitmentHex != "" && proof.MemberPub != "" {
		storedCommitment, err := h.store.GetIdentityCommitment(proof.MemberPub)
		if err != nil || storedCommitment == "" {
			return nil, fmt.Errorf("cannot verify commitment for member")
		}
		if storedCommitment != proof.IdentityCommitmentHex {
			return nil, fmt.Errorf("commitment mismatch")
		}
	}

	rootBytes, epoch, err := h.gs.GetMemberRoot(guildID)
	if err != nil || rootBytes == nil {
		return nil, fmt.Errorf("no Merkle root for guild")
	}
	if proof.Epoch != epoch {
		return nil, fmt.Errorf("epoch mismatch: proof=%d, current=%d", proof.Epoch, epoch)
	}
	root := merkle.RootFromBytes(rootBytes)
	ok, err := merkle.Verify(&proof, root)
	if err != nil {
		return nil, fmt.Errorf("proof verification error: %w", err)
	}
	if !ok {
		return nil, fmt.Errorf("invalid proof")
	}
	return &proof, nil
}

// ---------------------------------------------------------------------------
// Sealed sender verification
// ---------------------------------------------------------------------------

// maxMessagesPerBucket is the rate limit per nullifier per time bucket.
// A sealed sender can send at most this many messages before being throttled.
const maxMessagesPerBucket = crypto.DefaultRateLimit

// checkSealedSender verifies an X-Sealed-Sender proof from the request header.
// Returns (nullifier, true) if the proof is valid and within rate limits.
// Returns ("", false) if the header is absent, invalid, or rate-limited.
//
// The server accepts proofs built against the current epoch or the immediately
// previous epoch (to tolerate epoch transitions in flight).
func (h *handlers) checkSealedSender(guildID string, r *http.Request) (string, bool) {
	if !zkverify.IsReady() {
		return "", false
	}

	proofB64 := r.Header.Get("X-Sealed-Sender")
	if proofB64 == "" {
		return "", false
	}

	proofJSON, err := base64.StdEncoding.DecodeString(proofB64)
	if err != nil {
		return "", false
	}

	var ssp protocol.SealedSenderProof
	if err := json.Unmarshal(proofJSON, &ssp); err != nil || ssp.Proof == nil {
		return "", false
	}
	if ssp.GuildID != guildID {
		return "", false
	}
	if len(ssp.PublicSignals) < 4 {
		return "", false
	}

	// Verify the Merkle root matches the stored root for this guild.
	rootBytes, currentEpoch, err := h.gs.GetMemberRoot(guildID)
	if err != nil || rootBytes == nil {
		return "", false
	}
	// Accept current epoch or previous (for proofs built just before rotation).
	if ssp.Epoch != currentEpoch && ssp.Epoch != currentEpoch-1 {
		return "", false
	}
	storedRoot := merkle.RootFromBytes(rootBytes)
	expectedRootHex := storedRoot.Text(16)
	// Public signal index 1 is the root (nullifier, root, guildId, nullifierScope).
	if ssp.PublicSignals[1] != expectedRootHex && ssp.PublicSignals[1] != fmt.Sprintf("%064x", storedRoot) {
		// Try without zero-padding too (snarkjs emits decimal strings, not hex).
		// The circuit produces decimal public signals; verify by comparing big.Int.
		rootFromSignal := new(big.Int)
		rootFromSignal.SetString(ssp.PublicSignals[1], 10)
		if rootFromSignal.Cmp(storedRoot) != 0 {
			return "", false
		}
	}

	// Verify the nullifier scope is within the acceptable time window.
	// Accept current bucket and previous bucket (clock skew tolerance).
	now := time.Now().Unix()
	currentBucket := crypto.TimeBucket(now, crypto.DefaultBucketDuration)
	prevBucket := currentBucket - 1
	scopeCurrent, _ := crypto.ComputeNullifierScope(guildID, currentBucket)
	scopePrev, _ := crypto.ComputeNullifierScope(guildID, prevBucket)

	scopeFromSignal := new(big.Int)
	scopeFromSignal.SetString(ssp.PublicSignals[3], 10) // index 3 = nullifierScope
	if scopeFromSignal.Cmp(scopeCurrent) != 0 && scopeFromSignal.Cmp(scopePrev) != 0 {
		return "", false
	}

	// Verify the Groth16 proof.
	if err := zkverify.VerifyProof(ssp.Proof, ssp.PublicSignals); err != nil {
		return "", false
	}

	// Check and record rate limiting.
	nullifier := ssp.Nullifier
	if nullifier == "" {
		// Fall back to extracting from public signals if not in convenience field.
		nullifierInt := new(big.Int)
		nullifierInt.SetString(ssp.PublicSignals[0], 10)
		nullifier = nullifierInt.Text(16)
	}
	nullifierScope := ssp.NullifierScope
	if nullifierScope == "" {
		nullifierScope = scopeFromSignal.Text(16)
	}

	count, err := h.store.RecordNullifier(guildID, nullifier, nullifierScope)
	if err != nil || count > maxMessagesPerBucket {
		return "", false
	}

	return nullifier, true
}

// checkGuildAccess tries sealed sender first, then falls back to legacy
// membership proof. Returns true if the caller is authorized for the guild.
func (h *handlers) checkGuildAccess(guildID string, r *http.Request) bool {
	if _, ok := h.checkSealedSender(guildID, r); ok {
		return true
	}
	if isSealedSender(r) {
		return false // ZK proof was invalid, no fallback to legacy
	}
	pubKey := getPubKeyB64(r)
	return h.checkMembership(guildID, pubKey, r)
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

func (h *handlers) register(w http.ResponseWriter, r *http.Request) {
	var req protocol.RegisterRequest
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Name == "" || req.PubKey == "" {
		writeErr(w, http.StatusBadRequest, "name and pub_key are required")
		return
	}
	if h.store.UserExists(req.PubKey) {
		writeErr(w, http.StatusConflict, "public key already registered")
		return
	}
	u := h.store.RegisterUserWithCommitment(req.Name, req.PubKey, req.IdentityCommitment)
	writeJSON(w, http.StatusCreated, u)
}


func (h *handlers) listUsers(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, h.store.ListUsers())
}

// ---------------------------------------------------------------------------
// Guilds
// ---------------------------------------------------------------------------

func (h *handlers) createGuild(w http.ResponseWriter, r *http.Request) {
	var req protocol.CreateGuildRequest
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	ownerPub := getPubKeyB64(r)
	guildID, err := h.gs.CreateGuild(req.Name, ownerPub)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	info, _ := h.gs.GetGuild(guildID)
	writeJSON(w, http.StatusCreated, guildInfoToResponse(info))
}

func (h *handlers) getGuild(w http.ResponseWriter, r *http.Request) {
	guildID := chi.URLParam(r, "guildID")

	if !h.checkGuildAccess(guildID, r) {
		writeErr(w, http.StatusForbidden, "not a member of this guild")
		return
	}

	info, err := h.gs.GetGuild(guildID)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, guildInfoToResponse(info))
}

func guildInfoToResponse(info *guild.GuildInfo) protocol.GuildResponse {
	return protocol.GuildResponse{
		ID:       info.ID,
		Name:     info.Name,
		OwnerPub: info.OwnerPubKey,
	}
}

// ---------------------------------------------------------------------------
// Members / Invite
// ---------------------------------------------------------------------------

func (h *handlers) invite(w http.ResponseWriter, r *http.Request) {
	guildID := chi.URLParam(r, "guildID")

	if !h.checkGuildAccess(guildID, r) {
		writeErr(w, http.StatusForbidden, "not a member of this guild")
		return
	}

	var req protocol.InviteRequest
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.InviteePubKey == "" {
		writeErr(w, http.StatusBadRequest, "invitee_pub_key is required")
		return
	}

	// Membership is now recorded solely in encrypted state (via updateState).
	// Send WS notification to the invitee so they know to sync.
	if h.ws != nil {
		h.ws.BroadcastMemberEvent(guildID, "member_joined", req.InviteePubKey)
		info, _ := h.gs.GetGuild(guildID)
		if info != nil {
			h.ws.BroadcastToUser(req.InviteePubKey, map[string]any{
				"type":  "guild_added",
				"guild": guildInfoToResponse(info),
			})
		}
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "invited"})
}

func (h *handlers) kick(w http.ResponseWriter, r *http.Request) {
	guildID := chi.URLParam(r, "guildID")
	kickerPub := getPubKeyB64(r)

	// Permission check: verify caller is the guild owner.
	info, err := h.gs.GetGuild(guildID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "guild not found")
		return
	}
	if kickerPub != info.OwnerPubKey {
		writeErr(w, http.StatusForbidden, "only the guild owner can kick members")
		return
	}

	// Actual membership removal happens via updateState with the kicked
	// member removed from the Merkle tree. This endpoint is just a
	// permission check.
	writeJSON(w, http.StatusOK, map[string]string{"status": "kicked"})
}

func urlSafeToStdB64(s string) string {
	r := strings.NewReplacer("-", "+", "_", "/")
	return r.Replace(s)
}

func (h *handlers) uploadAvatar(w http.ResponseWriter, r *http.Request) {
	guildID := chi.URLParam(r, "guildID")

	if isSealedSender(r) {
		writeErr(w, http.StatusForbidden, "avatar upload requires identity")
		return
	}
	memberPub := getPubKeyB64(r)

	if !h.checkGuildAccess(guildID, r) {
		writeErr(w, http.StatusForbidden, "not a member of this guild")
		return
	}

	var req struct {
		EncryptedAvatarB64 string `json:"encrypted_avatar_b64"`
	}
	if err := decodeBody(r, &req); err != nil || req.EncryptedAvatarB64 == "" {
		writeErr(w, http.StatusBadRequest, "encrypted_avatar_b64 required")
		return
	}

	if err := h.store.SetGuildMemberAvatar(guildID, memberPub, req.EncryptedAvatarB64); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *handlers) getAvatars(w http.ResponseWriter, r *http.Request) {
	guildID := chi.URLParam(r, "guildID")

	if !h.checkGuildAccess(guildID, r) {
		writeErr(w, http.StatusForbidden, "not a member of this guild")
		return
	}

	avatars, err := h.store.GetGuildMemberAvatars(guildID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"avatars": avatars})
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

func (h *handlers) sendMessage(w http.ResponseWriter, r *http.Request) {
	guildID := chi.URLParam(r, "guildID")

	if !h.checkGuildAccess(guildID, r) {
		writeErr(w, http.StatusForbidden, "not a member of this guild")
		return
	}

	var req protocol.SendMessageRequest
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}

	env, err := h.store.StoreMessage(guildID, req.CiphertextB64)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if h.ws != nil {
		h.ws.BroadcastGuildMessage(guildID, env)
	}
	writeJSON(w, http.StatusCreated, env)
}

func (h *handlers) getMessages(w http.ResponseWriter, r *http.Request) {
	guildID := chi.URLParam(r, "guildID")

	if !h.checkGuildAccess(guildID, r) {
		writeErr(w, http.StatusForbidden, "not a member of this guild")
		return
	}

	var after time.Time
	if q := r.URL.Query().Get("after"); q != "" {
		if t, err := time.Parse(time.RFC3339Nano, q); err == nil {
			after = t
		}
	}
	writeJSON(w, http.StatusOK, h.store.ListMessages(guildID, after))
}

// ---------------------------------------------------------------------------
// Encrypted Guild State (Phase 2+)
// ---------------------------------------------------------------------------

// updateState handles POST /api/guilds/{guildID}/state
// This is the core privacy-preserving endpoint: the client sends:
//   - A new Poseidon Merkle root
//   - A new encrypted state blob
//   - Sealed keys for members (with hashed recipients)
//   - A proof of the sender's membership against the current root
//
// For the first state upload (guild has no root yet), the guild owner
// can set the initial root without a proof.
func (h *handlers) updateState(w http.ResponseWriter, r *http.Request) {
	guildID := chi.URLParam(r, "guildID")
	senderPub, hasPub := tryGetPubKeyB64(r)

	var req protocol.UpdateStateRequest
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Parse the new root.
	newRoot := new(big.Int)
	if _, ok := newRoot.SetString(req.NewRootHex, 16); !ok {
		writeErr(w, http.StatusBadRequest, "invalid new_root_hex")
		return
	}

	// Check current state.
	currentRootBytes, currentEpoch, _ := h.gs.GetMemberRoot(guildID)

	if currentRootBytes == nil {
		// First state upload — only the guild owner can initialize.
		// Requires identity (sealed sender cannot initialize).
		if !hasPub {
			writeErr(w, http.StatusForbidden, "sealed sender cannot initialize guild state")
			return
		}
		guildInfo, err := h.gs.GetGuild(guildID)
		if err != nil {
			writeErr(w, http.StatusNotFound, "guild not found")
			return
		}
		if senderPub != guildInfo.OwnerPubKey {
			writeErr(w, http.StatusForbidden, "only the guild owner can initialize state")
			return
		}
		if req.NewEpoch != 1 {
			writeErr(w, http.StatusBadRequest, "initial epoch must be 1")
			return
		}
	} else {
		// Subsequent update — verify proof (sealed sender or legacy).

		// Try sealed sender proof first (from X-Sealed-Sender header).
		sealedOK := false
		if _, ok := h.checkSealedSender(guildID, r); ok {
			sealedOK = true
		}

		if !sealedOK {
			// Sealed sender auth with no valid proof: reject.
			if isSealedSender(r) {
				writeErr(w, http.StatusForbidden, "sealed sender proof verification failed")
				return
			}
			// Fall back to legacy membership proof embedded in the request body.
			if req.Proof == nil {
				writeErr(w, http.StatusBadRequest, "proof required for state update")
				return
			}
			proof, err := h.verifyProofFromJSON(guildID, req.Proof)
			if err != nil {
				writeErr(w, http.StatusForbidden, fmt.Sprintf("proof verification failed: %v", err))
				return
			}
			if proof.MemberPub != senderPub {
				writeErr(w, http.StatusForbidden, "proof member_pub does not match authenticated user")
				return
			}
		}

		// Optimistic concurrency: epoch must be current + 1.
		if req.NewEpoch != currentEpoch+1 {
			writeErr(w, http.StatusConflict, fmt.Sprintf("epoch conflict: expected %d, got %d", currentEpoch+1, req.NewEpoch))
			return
		}
	}

	// Store the new root, state blob, and sealed keys atomically.
	rootBytes := newRoot.Bytes()
	if len(rootBytes) < 32 {
		padded := make([]byte, 32)
		copy(padded[32-len(rootBytes):], rootBytes)
		rootBytes = padded
	}

	if err := h.gs.SetMemberRoot(guildID, rootBytes, req.NewEpoch); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := h.store.SetStateBlob(guildID, req.NewEpoch, req.EncryptedBlobB64); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(req.SealedKeys) > 0 {
		if err := h.store.StoreKeysV2(guildID, req.SealedKeys); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	// Broadcast epoch change to all guild subscribers.
	if h.ws != nil {
		h.ws.BroadcastEpochChanged(guildID, req.NewEpoch)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"epoch":  req.NewEpoch,
	})
}

// getState handles GET /api/guilds/{guildID}/state
// Returns the encrypted state blob and current Merkle root.
// No membership check — the blob is encrypted and useless without the guild key.
func (h *handlers) getState(w http.ResponseWriter, r *http.Request) {
	guildID := chi.URLParam(r, "guildID")

	rootBytes, epoch, err := h.gs.GetMemberRoot(guildID)
	if err != nil || rootBytes == nil {
		writeErr(w, http.StatusNotFound, "no guild state available")
		return
	}
	root := merkle.RootFromBytes(rootBytes)

	_, blobB64, err := h.store.GetStateBlob(guildID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "no state blob available")
		return
	}

	writeJSON(w, http.StatusOK, protocol.GuildStateResponse{
		GuildID:          guildID,
		Epoch:            epoch,
		RootHex:          fmt.Sprintf("%x", root),
		EncryptedBlobB64: blobB64,
	})
}

// getKeysV2 handles GET /api/guilds/{guildID}/keys-v2?hash=<recipient_hash>
// Returns sealed keys looked up by Poseidon hash. No membership check — the
// hash itself is only computable by the actual member, and the sealed keys
// are encrypted and useless without the recipient's private key.
func (h *handlers) getKeysV2(w http.ResponseWriter, r *http.Request) {
	guildID := chi.URLParam(r, "guildID")

	recipientHash := r.URL.Query().Get("hash")
	if recipientHash == "" {
		if isSealedSender(r) {
			writeErr(w, http.StatusBadRequest, "hash parameter required for sealed sender")
			return
		}
		pubKey := getPubKeyB64(r)
		// Compute the hash for the requester.
		leaf, err := merkle.LeafHash(guildID, pubKey)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to compute recipient hash")
			return
		}
		recipientHash = fmt.Sprintf("%x", leaf)
	}

	keys, err := h.store.GetKeysV2(guildID, recipientHash)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

// ---------------------------------------------------------------------------
// User Guilds Blob
// ---------------------------------------------------------------------------

func (h *handlers) putGuildsBlob(w http.ResponseWriter, r *http.Request) {
	pubKey := getPubKeyB64(r)
	var req struct {
		EncryptedBlobB64 string `json:"encrypted_blob_b64"`
	}
	if err := decodeBody(r, &req); err != nil || req.EncryptedBlobB64 == "" {
		writeErr(w, http.StatusBadRequest, "encrypted_blob_b64 required")
		return
	}
	if err := h.store.SetUserGuildsBlob(pubKey, req.EncryptedBlobB64); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *handlers) getGuildsBlob(w http.ResponseWriter, r *http.Request) {
	pubKey := getPubKeyB64(r)
	blob, err := h.store.GetUserGuildsBlob(pubKey)
	if err != nil {
		writeErr(w, http.StatusNotFound, "no guilds blob")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"encrypted_blob_b64": blob})
}

// ---------------------------------------------------------------------------
// DMs
// ---------------------------------------------------------------------------

func (h *handlers) sendDM(w http.ResponseWriter, r *http.Request) {
	senderPub := getPubKeyB64(r)
	recipientPub := urlSafeToStdB64(chi.URLParam(r, "pubkey"))

	var req struct {
		CiphertextB64 string `json:"ciphertext_b64"`
		MessageType   int    `json:"message_type"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	messageType := req.MessageType
	if messageType == 0 {
		messageType = 2 // default: Signal message
	}

	msg, err := h.store.StoreDMMessage(senderPub, recipientPub, req.CiphertextB64, messageType)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if h.ws != nil {
		h.ws.BroadcastDM(recipientPub, msg)
	}
	writeJSON(w, http.StatusCreated, msg)
}

func (h *handlers) getDMs(w http.ResponseWriter, r *http.Request) {
	requesterPub := getPubKeyB64(r)
	peerPub := urlSafeToStdB64(chi.URLParam(r, "pubkey"))

	var after time.Time
	if q := r.URL.Query().Get("after"); q != "" {
		if t, err := time.Parse(time.RFC3339Nano, q); err == nil {
			after = t
		}
	}
	msgs := h.store.ListDMMessages(requesterPub, peerPub, after)
	writeJSON(w, http.StatusOK, msgs)
}

func (h *handlers) listDMConversations(w http.ResponseWriter, r *http.Request) {
	pubKey := getPubKeyB64(r)
	peers := h.store.ListDMConversations(pubKey)
	writeJSON(w, http.StatusOK, peers)
}

// ---------------------------------------------------------------------------
// Signal Pre-Keys
// ---------------------------------------------------------------------------

func (h *handlers) uploadPreKeys(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PubKey          string `json:"pub_key"`
		RegistrationID  int    `json:"registration_id"`
		IdentityKeyPub  string `json:"identity_key_pub"`
		SignedPreKeyID  int    `json:"signed_prekey_id"`
		SignedPreKeyPub string `json:"signed_prekey_pub"`
		SignedPreKeySig string `json:"signed_prekey_sig"`
		OneTimePreKeys  []struct {
			PreKeyID  int    `json:"prekey_id"`
			PreKeyPub string `json:"prekey_pub"`
		} `json:"one_time_prekeys"`
		KyberPreKeyID  int    `json:"kyber_prekey_id"`
		KyberPreKeyPub string `json:"kyber_prekey_pub"`
		KyberPreKeySig string `json:"kyber_prekey_sig"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}

	bundle := SignalPreKeyBundle{
		PubKey:          req.PubKey,
		RegistrationID:  req.RegistrationID,
		IdentityKeyPub:  req.IdentityKeyPub,
		SignedPreKeyID:  req.SignedPreKeyID,
		SignedPreKeyPub: req.SignedPreKeyPub,
		SignedPreKeySig: req.SignedPreKeySig,
		KyberPreKeyID:   req.KyberPreKeyID,
		KyberPreKeyPub:  req.KyberPreKeyPub,
		KyberPreKeySig:  req.KyberPreKeySig,
	}
	if err := h.store.StoreSignalPreKeyBundle(bundle); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	if len(req.OneTimePreKeys) > 0 {
		otks := make([]SignalOneTimePreKey, len(req.OneTimePreKeys))
		for i, k := range req.OneTimePreKeys {
			otks[i] = SignalOneTimePreKey{PubKey: req.PubKey, PreKeyID: k.PreKeyID, PreKeyPub: k.PreKeyPub}
		}
		if err := h.store.StoreSignalOneTimePreKeys(req.PubKey, otks); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *handlers) getPreKeys(w http.ResponseWriter, r *http.Request) {
	pubKey := urlSafeToStdB64(chi.URLParam(r, "pubkey"))
	bundle, otk, err := h.store.GetSignalPreKeyBundle(pubKey)
	if err != nil {
		writeErr(w, http.StatusNotFound, "no pre-key bundle found")
		return
	}

	resp := map[string]any{
		"pub_key":           bundle.PubKey,
		"registration_id":   bundle.RegistrationID,
		"identity_key_pub":  bundle.IdentityKeyPub,
		"signed_prekey_id":  bundle.SignedPreKeyID,
		"signed_prekey_pub": bundle.SignedPreKeyPub,
		"signed_prekey_sig": bundle.SignedPreKeySig,
		"kyber_prekey_id":   bundle.KyberPreKeyID,
		"kyber_prekey_pub":  bundle.KyberPreKeyPub,
		"kyber_prekey_sig":  bundle.KyberPreKeySig,
	}
	if otk != nil {
		resp["one_time_prekey"] = map[string]any{
			"prekey_id":  otk.PreKeyID,
			"prekey_pub": otk.PreKeyPub,
		}
	}
	writeJSON(w, http.StatusOK, resp)
}
