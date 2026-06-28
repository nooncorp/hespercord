package crypto

import (
	"math/big"

	"github.com/iden3/go-iden3-crypto/poseidon"
)

// DefaultBucketDuration is the default time window in seconds for nullifier
// scopes. Within one window, the same member has the same nullifier.
// Across windows, nullifiers are unlinkable.
const DefaultBucketDuration int64 = 60

// DefaultRateLimit is the maximum number of messages allowed per nullifier per
// time bucket. This enforces per-anonymous-member rate limiting.
const DefaultRateLimit = 100

// TimeBucket returns the bucket index for a given unix timestamp and duration.
// All timestamps within [n*duration, (n+1)*duration) map to the same bucket.
func TimeBucket(unixTimestamp, bucketDuration int64) int64 {
	if bucketDuration <= 0 {
		bucketDuration = DefaultBucketDuration
	}
	return unixTimestamp / bucketDuration
}

// ComputeNullifierScope computes Poseidon(guildID_fe, timeBucket_fe).
// This is the "external nullifier" scoped to a guild and time window.
// Must produce the same value as the TypeScript implementation for the
// same inputs.
func ComputeNullifierScope(guildID string, timeBucket int64) (*big.Int, error) {
	gFE := bytesToFieldElement([]byte(guildID))
	tFE := big.NewInt(timeBucket)
	return poseidon.Hash([]*big.Int{gFE, tFE})
}

// ComputeNullifier computes Poseidon(identitySecret, nullifierScope).
// Only the client can compute this value since identitySecret is private.
// The server receives the nullifier as part of the public ZK proof signals.
func ComputeNullifier(identitySecret, nullifierScope *big.Int) (*big.Int, error) {
	return poseidon.Hash([]*big.Int{identitySecret, nullifierScope})
}
