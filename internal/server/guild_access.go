package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"time"

	"github.com/anthropic/angelcord/internal/crypto"
	"github.com/anthropic/angelcord/internal/merkle"
	"github.com/anthropic/angelcord/internal/protocol"
	"github.com/anthropic/angelcord/internal/zkverify"
)

// ---------------------------------------------------------------------------
// Rate limiting
// ---------------------------------------------------------------------------

// maxMessagesPerBucket is the rate limit per nullifier per time bucket.
// A sealed sender can send at most this many messages before being throttled.
const maxMessagesPerBucket = crypto.DefaultRateLimit

// ErrRateLimited is returned when a sealed sender exceeds the per-bucket rate limit.
var ErrRateLimited = errors.New("sealed sender rate limited")

// ---------------------------------------------------------------------------
// Guild access verification
// ---------------------------------------------------------------------------

// checkGuildAccess verifies guild access via sealed sender proof or
// commitment-based membership proof. Returns:
//   - (true, nil) on success
//   - (false, ErrRateLimited) when rate limited (caller should return 429)
//   - (false, err) on verification failure (sealed sender proof rejected)
//   - (false, nil) when no proof provided (pubkey auth without membership header)
func (h *handlers) checkGuildAccess(guildID string, r *http.Request) (bool, error) {
	if isSealedSender(r) {
		err := h.checkSealedSender(guildID, r)
		return err == nil, err
	}

	return h.checkMembership(guildID, getPubKeyB64(r), r), nil
}

// requireGuildAccess checks guild access and writes an error response if denied.
// Returns true on success, false if denied (error already written).
func (h *handlers) requireGuildAccess(w http.ResponseWriter, r *http.Request, guildID string) bool {
	ok, err := h.checkGuildAccess(guildID, r)
	if errors.Is(err, ErrRateLimited) {
		writeErr(w, http.StatusTooManyRequests, "rate limited")
		return false
	}
	if !ok {
		writeErr(w, http.StatusForbidden, "not a member of this guild")
		return false
	}
	return true
}

// requireGuildOwner checks that the request is from the guild owner (not
// sealed sender). Writes an error and returns false if denied.
func (h *handlers) requireGuildOwner(w http.ResponseWriter, r *http.Request, guildID string) bool {
	pubKey, ok := requirePubkeyIdentity(w, r)
	if !ok {
		return false
	}
	info, err := h.gs.GetGuild(guildID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "guild not found")
		return false
	}
	if pubKey != info.OwnerPubKey {
		writeErr(w, http.StatusForbidden, "only the guild owner can perform this action")
		return false
	}
	return true
}

// ---------------------------------------------------------------------------
// Sealed sender verification
// ---------------------------------------------------------------------------

// checkSealedSender verifies an X-Sealed-Sender proof from the request header.
// Returns nil on success, ErrRateLimited when over limit, or a descriptive
// error for any other verification failure.
//
// The server accepts proofs built against the current epoch or the immediately
// previous epoch (to tolerate epoch transitions in flight).
func (h *handlers) checkSealedSender(guildID string, r *http.Request) error {
	if !zkverify.IsReady() {
		return fmt.Errorf("ZK verification not available")
	}

	proofB64 := r.Header.Get("X-Sealed-Sender")
	if proofB64 == "" {
		return fmt.Errorf("no sealed sender proof")
	}

	proofJSON, err := base64.StdEncoding.DecodeString(proofB64)
	if err != nil {
		return fmt.Errorf("invalid proof encoding")
	}

	var ssp protocol.SealedSenderProof
	if err := json.Unmarshal(proofJSON, &ssp); err != nil || ssp.Proof == nil {
		return fmt.Errorf("invalid proof format")
	}
	if ssp.GuildID != guildID {
		return fmt.Errorf("guild ID mismatch")
	}
	if len(ssp.PublicSignals) < 4 {
		return fmt.Errorf("insufficient public signals")
	}

	// Verify the Merkle root matches the stored root for this guild.
	rootBytes, currentEpoch, err := h.gs.GetMemberRoot(guildID)
	if err != nil || rootBytes == nil {
		return fmt.Errorf("no Merkle root for guild")
	}
	// Accept current epoch or previous (for proofs built just before rotation).
	if ssp.Epoch != currentEpoch && ssp.Epoch != currentEpoch-1 {
		return fmt.Errorf("epoch out of range")
	}

	// Always compare roots via big.Int (snarkjs emits decimal strings).
	storedRoot := merkle.RootFromBytes(rootBytes)
	rootFromSignal := new(big.Int)
	rootFromSignal.SetString(ssp.PublicSignals[1], 10)
	if rootFromSignal.Cmp(storedRoot) != 0 {
		return fmt.Errorf("root mismatch")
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
		return fmt.Errorf("nullifier scope out of range")
	}

	// Verify the Groth16 proof.
	if err := zkverify.VerifyProof(ssp.Proof, ssp.PublicSignals); err != nil {
		return fmt.Errorf("proof verification failed")
	}

	// SECURITY: Always derive nullifier and scope from the cryptographically
	// verified public signals, never from user-supplied convenience fields.
	nullifierInt := new(big.Int)
	nullifierInt.SetString(ssp.PublicSignals[0], 10)
	nullifier := nullifierInt.Text(16)

	nullifierScope := scopeFromSignal.Text(16)

	// Check and record rate limiting. Returns 429 when over limit.
	count, err := h.store.RecordNullifier(guildID, nullifier, nullifierScope)
	if err != nil {
		return fmt.Errorf("nullifier recording failed: %w", err)
	}
	if count > maxMessagesPerBucket {
		return ErrRateLimited
	}

	return nil
}

// ---------------------------------------------------------------------------
// Commitment-based membership proof verification
// ---------------------------------------------------------------------------

// checkMembership verifies guild membership via commitment-based Poseidon
// Merkle proof header. The proof must contain an identity commitment; the
// leaf hash is Poseidon(guildID, commitment).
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
	if proof.MemberPub != pubKey || proof.GuildID != guildID {
		return false
	}

	// Verify the claimed commitment matches the registered one.
	storedCommitment, err := h.store.GetIdentityCommitment(pubKey)
	if err != nil || storedCommitment == "" || storedCommitment != proof.IdentityCommitmentHex {
		return false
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

	// Verify the claimed commitment matches the registered one.
	if proof.MemberPub != "" {
		storedCommitment, err := h.store.GetIdentityCommitment(proof.MemberPub)
		if err != nil || storedCommitment == "" || storedCommitment != proof.IdentityCommitmentHex {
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
