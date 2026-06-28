package crypto

import (
	"math/big"

	"github.com/iden3/go-iden3-crypto/poseidon"
)

// BN254 field prime (alt_bn128 scalar field order).
// Kept here so this package can operate on field elements without importing merkle.
var bn254Prime, _ = new(big.Int).SetString(
	"21888242871839275222246405745257275088548364400416034343698204186575808495617", 10)

func bytesToFieldElement(b []byte) *big.Int {
	n := new(big.Int).SetBytes(b)
	return n.Mod(n, bn254Prime)
}

// DeriveIdentitySecret derives a BN254 field element from an Ed25519 private
// seed. The result is the "identity secret" used for ZK membership proofs —
// it is never transmitted to the server.
//
//	identity_secret = Poseidon(BytesToFE("hespercord-zk-identity"), BytesToFE(seed))
//
// Using Poseidon instead of a raw hash gives a value that is natively a
// field element, avoiding any reduction ambiguity. The fixed domain tag
// prevents collisions with any other Poseidon preimage in the system.
func DeriveIdentitySecret(seed []byte) (*big.Int, error) {
	domainFE := bytesToFieldElement([]byte("hespercord-zk-identity"))
	seedFE := bytesToFieldElement(seed)
	return poseidon.Hash([]*big.Int{domainFE, seedFE})
}

// IdentityCommitment computes the public commitment from an identity secret.
//
//	commitment = Poseidon(identity_secret)
//
// The commitment is safe to share publicly — the server stores it alongside
// the Ed25519 public key. Knowing the commitment does not reveal the secret,
// and knowing the secret allows proving membership without revealing which
// member you are.
func IdentityCommitment(identitySecret *big.Int) (*big.Int, error) {
	return poseidon.Hash([]*big.Int{identitySecret})
}

// IdentityCommitmentHex returns the commitment as a hex string.
func IdentityCommitmentHex(identitySecret *big.Int) (string, error) {
	c, err := IdentityCommitment(identitySecret)
	if err != nil {
		return "", err
	}
	return c.Text(16), nil
}
