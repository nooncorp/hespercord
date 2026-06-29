package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/anthropic/angelcord/internal/guild"
	"github.com/anthropic/angelcord/internal/merkle"
	"github.com/anthropic/angelcord/internal/protocol"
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
	ownerPub, ok := requirePubkeyIdentity(w, r)
	if !ok {
		return
	}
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

	if !h.requireGuildAccess(w, r, guildID) {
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

	if !h.requireGuildAccess(w, r, guildID) {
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
	if !h.requireGuildOwner(w, r, guildID) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "kicked"})
}

func urlSafeToStdB64(s string) string {
	r := strings.NewReplacer("-", "+", "_", "/")
	return r.Replace(s)
}

func (h *handlers) uploadAvatar(w http.ResponseWriter, r *http.Request) {
	guildID := chi.URLParam(r, "guildID")

	pubKey, ok := requirePubkeyIdentity(w, r)
	if !ok {
		return
	}
	if !h.requireGuildAccess(w, r, guildID) {
		return
	}

	var req struct {
		EncryptedAvatarB64 string `json:"encrypted_avatar_b64"`
	}
	if err := decodeBody(r, &req); err != nil || req.EncryptedAvatarB64 == "" {
		writeErr(w, http.StatusBadRequest, "encrypted_avatar_b64 required")
		return
	}

	if err := h.store.SetGuildMemberAvatar(guildID, pubKey, req.EncryptedAvatarB64); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *handlers) getAvatars(w http.ResponseWriter, r *http.Request) {
	guildID := chi.URLParam(r, "guildID")

	if !h.requireGuildAccess(w, r, guildID) {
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

	if !h.requireGuildAccess(w, r, guildID) {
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

	if !h.requireGuildAccess(w, r, guildID) {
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
func (h *handlers) updateState(w http.ResponseWriter, r *http.Request) {
	guildID := chi.URLParam(r, "guildID")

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
		if !h.requireGuildOwner(w, r, guildID) {
			return
		}
		if req.NewEpoch != 1 {
			writeErr(w, http.StatusBadRequest, "initial epoch must be 1")
			return
		}
	} else {
		// Subsequent update — verify membership via header proofs.
		ok, err := h.checkGuildAccess(guildID, r)
		if errors.Is(err, ErrRateLimited) {
			writeErr(w, http.StatusTooManyRequests, "rate limited")
			return
		}

		if !ok {
			if err != nil {
				// Sealed sender proof failed — no fallback.
				writeErr(w, http.StatusForbidden, "proof verification failed")
				return
			}
			// Pubkey auth but no membership header — try inline proof in body.
			if req.Proof == nil {
				writeErr(w, http.StatusBadRequest, "proof required for state update")
				return
			}
			senderPub := getPubKeyB64(r) // safe: not sealed sender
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
func (h *handlers) getKeysV2(w http.ResponseWriter, r *http.Request) {
	guildID := chi.URLParam(r, "guildID")

	recipientHash := r.URL.Query().Get("hash")
	if recipientHash == "" {
		pubKey, ok := requirePubkeyIdentity(w, r)
		if !ok {
			return
		}
		commitmentHex, err := h.store.GetIdentityCommitment(pubKey)
		if err != nil || commitmentHex == "" {
			writeErr(w, http.StatusBadRequest, "no identity commitment registered")
			return
		}
		commitment := new(big.Int)
		commitment.SetString(commitmentHex, 16)
		leaf, err := merkle.LeafHash(guildID, commitment)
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
	pubKey, ok := requirePubkeyIdentity(w, r)
	if !ok {
		return
	}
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
	pubKey, ok := requirePubkeyIdentity(w, r)
	if !ok {
		return
	}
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
	senderPub, ok := requirePubkeyIdentity(w, r)
	if !ok {
		return
	}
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
	requesterPub, ok := requirePubkeyIdentity(w, r)
	if !ok {
		return
	}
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
	pubKey, ok := requirePubkeyIdentity(w, r)
	if !ok {
		return
	}
	peers := h.store.ListDMConversations(pubKey)
	writeJSON(w, http.StatusOK, peers)
}

// ---------------------------------------------------------------------------
// Signal Pre-Keys
// ---------------------------------------------------------------------------

func (h *handlers) uploadPreKeys(w http.ResponseWriter, r *http.Request) {
	// SECURITY: Enforce that the authenticated user can only upload pre-keys
	// for their own identity. Without this check, any authenticated user could
	// overwrite another user's pre-key bundle, enabling DM MITM attacks.
	authedPub, ok := requirePubkeyIdentity(w, r)
	if !ok {
		return
	}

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

	if req.PubKey != authedPub {
		writeErr(w, http.StatusForbidden, "can only upload pre-keys for your own public key")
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
