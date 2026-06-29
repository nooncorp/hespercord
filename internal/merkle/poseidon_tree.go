// Package merkle implements a Poseidon-based Merkle tree for ZK-friendly
// guild membership proofs. Uses the BN254 (alt_bn128) field, which is
// ~300 constraints in a SNARK circuit vs millions for SHA-256.
//
// The same algorithm is implemented in TypeScript (web/src/lib/poseidon-merkle.ts)
// and both must produce identical outputs for the same inputs.
package merkle

import (
	"encoding/json"
	"fmt"
	"math/big"
	"sort"

	"github.com/iden3/go-iden3-crypto/poseidon"
)

// BN254 field prime (alt_bn128 scalar field order).
var FieldPrime, _ = new(big.Int).SetString(
	"21888242871839275222246405745257275088548364400416034343698204186575808495617", 10)

// CircuitDepth is the fixed depth expected by the sealed_sender ZK circuit.
// Trees with fewer leaves are extended to this depth using zero subtree hashes.
const CircuitDepth = 20

// zeroHashes[k] is the root of a complete empty binary Merkle tree of depth k
// using Poseidon hashes. zeroHashes[0] = 0, zeroHashes[k] = Poseidon(zeroHashes[k-1], zeroHashes[k-1]).
var zeroHashes [CircuitDepth + 1]*big.Int

func init() {
	zeroHashes[0] = big.NewInt(0)
	for k := 1; k <= CircuitDepth; k++ {
		h, err := poseidon.Hash([]*big.Int{zeroHashes[k-1], zeroHashes[k-1]})
		if err != nil {
			panic(fmt.Sprintf("merkle: precompute zero hash level %d: %v", k, err))
		}
		zeroHashes[k] = h
	}
}

// BytesToFieldElement interprets b as a big-endian unsigned integer and
// reduces mod the BN254 field prime. Both Go and TypeScript use this same
// conversion for cross-language determinism.
func BytesToFieldElement(b []byte) *big.Int {
	n := new(big.Int).SetBytes(b)
	return n.Mod(n, FieldPrime)
}

// LeafHash computes Poseidon(guildID_fe, identityCommitment) for use in
// sealed-sender Merkle trees. The identity commitment is Poseidon(identitySecret)
// and is public; the secret is never stored on the server.
func LeafHash(guildID string, identityCommitment *big.Int) (*big.Int, error) {
	gFE := BytesToFieldElement([]byte(guildID))
	return poseidon.Hash([]*big.Int{gFE, identityCommitment})
}

// PoseidonMerkleTree holds the full tree for proof generation.
type PoseidonMerkleTree struct {
	Root   *big.Int
	Leaves []*big.Int   // sorted leaf hashes (pre-padding)
	Layers [][]*big.Int // each layer is padded to even length; last layer is the root
}

// BuildTree builds a Poseidon Merkle tree from a list of identity commitments.
// Each commitment is Poseidon(identitySecret) for one guild member.
// Returns a tree whose root commits to the set without revealing members.
func BuildTree(guildID string, commitments []*big.Int) (*PoseidonMerkleTree, error) {
	if len(commitments) == 0 {
		return &PoseidonMerkleTree{Root: big.NewInt(0)}, nil
	}

	gFE := BytesToFieldElement([]byte(guildID))

	leaves := make([]*big.Int, len(commitments))
	for i, c := range commitments {
		h, err := poseidon.Hash([]*big.Int{gFE, c})
		if err != nil {
			return nil, fmt.Errorf("leaf hash %d: %w", i, err)
		}
		leaves[i] = h
	}

	sort.Slice(leaves, func(i, j int) bool {
		return leaves[i].Cmp(leaves[j]) < 0
	})

	var layers [][]*big.Int
	current := copyBigInts(leaves)

	for len(current) > 1 {
		if len(current)%2 != 0 {
			current = append(current, new(big.Int).Set(current[len(current)-1]))
		}
		layers = append(layers, current)

		next := make([]*big.Int, len(current)/2)
		for i := 0; i < len(current); i += 2 {
			h, err := poseidon.Hash([]*big.Int{current[i], current[i+1]})
			if err != nil {
				return nil, fmt.Errorf("internal hash: %w", err)
			}
			next[i/2] = h
		}
		current = next
	}
	layers = append(layers, current)

	return &PoseidonMerkleTree{
		Root:   current[0],
		Leaves: leaves,
		Layers: layers,
	}, nil
}

// Prove generates a Merkle inclusion proof for a member identified by their
// identity commitment. Used with BuildTree.
func Prove(tree *PoseidonMerkleTree, guildID string, identityCommitment *big.Int, epoch int) (*MembershipProof, error) {
	leaf, err := LeafHash(guildID, identityCommitment)
	if err != nil {
		return nil, fmt.Errorf("compute leaf hash: %w", err)
	}

	idx := -1
	if len(tree.Layers) > 0 {
		for i, l := range tree.Layers[0] {
			if l.Cmp(leaf) == 0 {
				idx = i
				break
			}
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("commitment not in tree")
	}

	siblings := make([]*big.Int, 0, len(tree.Layers)-1)
	pathBits := make([]bool, 0, len(tree.Layers)-1)

	for layerIdx := 0; layerIdx < len(tree.Layers)-1; layerIdx++ {
		layer := tree.Layers[layerIdx]
		if idx%2 == 0 {
			siblings = append(siblings, layer[idx+1])
			pathBits = append(pathBits, false)
		} else {
			siblings = append(siblings, layer[idx-1])
			pathBits = append(pathBits, true)
		}
		idx /= 2
	}

	return &MembershipProof{
		GuildID:            guildID,
		IdentityCommitment: identityCommitment,
		LeafHash:           leaf,
		Siblings:           siblings,
		PathBits:           pathBits,
		Root:               tree.Root,
		Epoch:              epoch,
	}, nil
}

// ExtendRoot extends a natural-depth Merkle root to a fixed CircuitDepth (20)
// root by hashing with zero subtree hashes at each missing level.
// For each level from naturalDepth to CircuitDepth-1:
//
//	root = Poseidon(root, zeroHashes[level])
//
// This is equivalent to embedding the natural tree as the left subtree of a
// depth-20 tree where all right subtrees are empty.
func ExtendRoot(naturalRoot *big.Int, naturalDepth int) *big.Int {
	root := new(big.Int).Set(naturalRoot)
	for level := naturalDepth; level < CircuitDepth; level++ {
		h, err := poseidon.Hash([]*big.Int{root, zeroHashes[level]})
		if err != nil {
			panic(fmt.Sprintf("merkle: extend root level %d: %v", level, err))
		}
		root = h
	}
	return root
}

// NaturalDepth returns the number of layers (depth) in the tree, excluding the root layer.
func (t *PoseidonMerkleTree) NaturalDepth() int {
	if len(t.Layers) <= 1 {
		return 0
	}
	return len(t.Layers) - 1
}

// ProveExtended generates a depth-20 Merkle inclusion proof by first calling
// Prove for the natural tree, then padding siblings and pathBits to CircuitDepth.
// The extended root is also computed so it matches what the server stores.
func ProveExtended(tree *PoseidonMerkleTree, guildID string, commitment *big.Int, epoch int) (*MembershipProof, error) {
	proof, err := Prove(tree, guildID, commitment, epoch)
	if err != nil {
		return nil, err
	}

	naturalDepth := tree.NaturalDepth()

	// Pad siblings with zero hashes for levels naturalDepth..CircuitDepth-1.
	for level := naturalDepth; level < CircuitDepth; level++ {
		proof.Siblings = append(proof.Siblings, zeroHashes[level])
		proof.PathBits = append(proof.PathBits, false)
	}

	// Replace root with the extended root.
	proof.Root = ExtendRoot(tree.Root, naturalDepth)

	return proof, nil
}

// --------------------------------------------------------------------------
// MembershipProof with JSON serialization (hex-encoded big.Int fields)
// --------------------------------------------------------------------------

// MembershipProof is the Merkle path data used by the ZK prover and for
// legacy (non-sealed-sender) guild access verification.
// The leaf hash is computed as Poseidon(guildID, identityCommitment).
type MembershipProof struct {
	GuildID            string     `json:"guild_id"`
	MemberPub          string     `json:"member_pub,omitempty"` // pubkey of the member (for auth binding, not used in leaf hash)
	IdentityCommitment *big.Int   `json:"-"`
	LeafHash           *big.Int   `json:"-"`
	Siblings           []*big.Int `json:"-"`
	PathBits           []bool     `json:"path_bits"`
	Root               *big.Int   `json:"-"`
	Epoch              int        `json:"epoch"`

	// JSON-friendly hex representations (populated by MarshalJSON).
	IdentityCommitmentHex string   `json:"identity_commitment"`
	LeafHashHex           string   `json:"leaf_hash"`
	SiblingsHex           []string `json:"siblings"`
	RootHex               string   `json:"root"`
}

func (p *MembershipProof) MarshalJSON() ([]byte, error) {
	type Alias MembershipProof
	return json.Marshal(&struct {
		IdentityCommitmentHex string   `json:"identity_commitment"`
		LeafHashHex           string   `json:"leaf_hash"`
		SiblingsHex           []string `json:"siblings"`
		RootHex               string   `json:"root"`
		*Alias
	}{
		IdentityCommitmentHex: bigIntToHex(p.IdentityCommitment),
		LeafHashHex:           bigIntToHex(p.LeafHash),
		SiblingsHex:           bigIntsToHex(p.Siblings),
		RootHex:               bigIntToHex(p.Root),
		Alias:                 (*Alias)(p),
	})
}

func (p *MembershipProof) UnmarshalJSON(data []byte) error {
	type Alias MembershipProof
	aux := &struct {
		IdentityCommitmentHex string   `json:"identity_commitment"`
		LeafHashHex           string   `json:"leaf_hash"`
		SiblingsHex           []string `json:"siblings"`
		RootHex               string   `json:"root"`
		*Alias
	}{
		Alias: (*Alias)(p),
	}
	if err := json.Unmarshal(data, aux); err != nil {
		return err
	}
	p.IdentityCommitment = hexToBigInt(aux.IdentityCommitmentHex)
	p.LeafHash = hexToBigInt(aux.LeafHashHex)
	p.Root = hexToBigInt(aux.RootHex)
	p.Siblings = make([]*big.Int, len(aux.SiblingsHex))
	for i, s := range aux.SiblingsHex {
		p.Siblings[i] = hexToBigInt(s)
	}
	return nil
}

// Verify checks a membership proof against an expected root.
// Returns true if the proof is valid. The leaf is always computed as
// Poseidon(guildID, identityCommitment).
func Verify(proof *MembershipProof, expectedRoot *big.Int) (bool, error) {
	commitment := proof.IdentityCommitment
	if commitment == nil && proof.IdentityCommitmentHex != "" {
		commitment = hexToBigInt(proof.IdentityCommitmentHex)
	}
	if commitment == nil || commitment.Sign() == 0 {
		return false, fmt.Errorf("no identity commitment in proof")
	}

	leaf, err := LeafHash(proof.GuildID, commitment)
	if err != nil {
		return false, fmt.Errorf("compute leaf hash: %w", err)
	}
	if leaf.Cmp(proof.LeafHash) != 0 {
		return false, nil
	}

	current := new(big.Int).Set(leaf)
	for i, sibling := range proof.Siblings {
		var left, right *big.Int
		if proof.PathBits[i] {
			left = sibling
			right = current
		} else {
			left = current
			right = sibling
		}
		current, err = poseidon.Hash([]*big.Int{left, right})
		if err != nil {
			return false, fmt.Errorf("hash at level %d: %w", i, err)
		}
	}

	return current.Cmp(expectedRoot) == 0, nil
}

// --------------------------------------------------------------------------
// Helpers
// --------------------------------------------------------------------------

func copyBigInts(src []*big.Int) []*big.Int {
	dst := make([]*big.Int, len(src))
	for i, v := range src {
		dst[i] = new(big.Int).Set(v)
	}
	return dst
}

func bigIntToHex(n *big.Int) string {
	if n == nil {
		return "0"
	}
	return fmt.Sprintf("%x", n)
}

func bigIntsToHex(ns []*big.Int) []string {
	out := make([]string, len(ns))
	for i, n := range ns {
		out[i] = bigIntToHex(n)
	}
	return out
}

func hexToBigInt(s string) *big.Int {
	n := new(big.Int)
	n.SetString(s, 16)
	return n
}

// RootBytes returns the 32-byte big-endian representation of the Merkle root,
// suitable for storage in a database BLOB column.
func (t *PoseidonMerkleTree) RootBytes() []byte {
	b := t.Root.Bytes()
	if len(b) >= 32 {
		return b[:32]
	}
	// Left-pad with zeros.
	padded := make([]byte, 32)
	copy(padded[32-len(b):], b)
	return padded
}

// RootFromBytes reconstructs a big.Int root from its 32-byte representation.
func RootFromBytes(b []byte) *big.Int {
	return new(big.Int).SetBytes(b)
}
