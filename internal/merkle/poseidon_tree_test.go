package merkle

import (
	"encoding/json"
	"math/big"
	"testing"

	"github.com/iden3/go-iden3-crypto/poseidon"
)

func TestBytesToFieldElement(t *testing.T) {
	// A 32-byte value larger than the field prime should wrap.
	allFF := make([]byte, 32)
	for i := range allFF {
		allFF[i] = 0xff
	}
	fe := BytesToFieldElement(allFF)
	if fe.Cmp(FieldPrime) >= 0 {
		t.Fatalf("field element %s >= prime", fe)
	}
	// Small values should pass through unchanged.
	small := BytesToFieldElement([]byte{1, 2, 3})
	expected := new(big.Int).SetBytes([]byte{1, 2, 3})
	if small.Cmp(expected) != 0 {
		t.Fatalf("expected %s, got %s", expected, small)
	}
}

func TestBuildTree_SingleMember(t *testing.T) {
	commitments := []*big.Int{big.NewInt(111)}
	tree, err := BuildTree("guild-1", commitments)
	if err != nil {
		t.Fatal(err)
	}
	if tree.Root.Sign() == 0 {
		t.Fatal("root should not be zero for non-empty tree")
	}
	if len(tree.Leaves) != 1 {
		t.Fatalf("expected 1 leaf, got %d", len(tree.Leaves))
	}

	// Prove and verify.
	proof, err := Prove(tree, "guild-1", commitments[0], 1)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := Verify(proof, tree.Root)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("valid proof should verify")
	}
}

func TestBuildTree_TwoMembers(t *testing.T) {
	commitments := []*big.Int{big.NewInt(111), big.NewInt(222)}
	tree, err := BuildTree("guild-1", commitments)
	if err != nil {
		t.Fatal(err)
	}
	if len(tree.Leaves) != 2 {
		t.Fatalf("expected 2 leaves, got %d", len(tree.Leaves))
	}

	// Both members should produce valid proofs.
	for _, c := range commitments {
		proof, err := Prove(tree, "guild-1", c, 1)
		if err != nil {
			t.Fatalf("prove commitment %s: %v", c, err)
		}
		ok, err := Verify(proof, tree.Root)
		if err != nil {
			t.Fatalf("verify commitment %s: %v", c, err)
		}
		if !ok {
			t.Fatalf("proof for commitment %s should verify", c)
		}
	}
}

func TestBuildTree_ThreeMembers(t *testing.T) {
	// Odd number of members triggers leaf duplication.
	commitments := []*big.Int{big.NewInt(111), big.NewInt(222), big.NewInt(333)}
	tree, err := BuildTree("guild-1", commitments)
	if err != nil {
		t.Fatal(err)
	}
	if len(tree.Leaves) != 3 {
		t.Fatalf("expected 3 leaves, got %d", len(tree.Leaves))
	}

	for _, c := range commitments {
		proof, err := Prove(tree, "guild-1", c, 1)
		if err != nil {
			t.Fatalf("prove commitment %s: %v", c, err)
		}
		ok, err := Verify(proof, tree.Root)
		if err != nil {
			t.Fatalf("verify commitment %s: %v", c, err)
		}
		if !ok {
			t.Fatalf("proof for commitment %s should verify", c)
		}
	}
}

func TestBuildTree_ManyMembers(t *testing.T) {
	commitments := make([]*big.Int, 20)
	for i := range commitments {
		commitments[i] = big.NewInt(int64(100 + i))
	}
	tree, err := BuildTree("big-guild", commitments)
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range commitments {
		proof, err := Prove(tree, "big-guild", c, 1)
		if err != nil {
			t.Fatalf("prove commitment %s: %v", c, err)
		}
		ok, err := Verify(proof, tree.Root)
		if err != nil {
			t.Fatalf("verify commitment %s: %v", c, err)
		}
		if !ok {
			t.Fatalf("proof for commitment %s should verify", c)
		}
	}
}

func TestVerify_RejectsWrongRoot(t *testing.T) {
	commitments := []*big.Int{big.NewInt(111), big.NewInt(222)}
	tree, err := BuildTree("guild-1", commitments)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := Prove(tree, "guild-1", commitments[0], 1)
	if err != nil {
		t.Fatal(err)
	}

	wrongRoot := new(big.Int).Add(tree.Root, big.NewInt(1))
	ok, err := Verify(proof, wrongRoot)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("proof should not verify against wrong root")
	}
}

func TestVerify_RejectsNonMember(t *testing.T) {
	commitments := []*big.Int{big.NewInt(111), big.NewInt(222)}
	tree, err := BuildTree("guild-1", commitments)
	if err != nil {
		t.Fatal(err)
	}

	_, err = Prove(tree, "guild-1", big.NewInt(999), 1)
	if err == nil {
		t.Fatal("expected error for non-member")
	}
}

func TestVerify_RejectsCrossGuild(t *testing.T) {
	commitments := []*big.Int{big.NewInt(111), big.NewInt(222)}
	tree1, err := BuildTree("guild-1", commitments)
	if err != nil {
		t.Fatal(err)
	}
	tree2, err := BuildTree("guild-2", commitments)
	if err != nil {
		t.Fatal(err)
	}

	// Proof from guild-1 should not verify against guild-2's root.
	proof, err := Prove(tree1, "guild-1", commitments[0], 1)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := Verify(proof, tree2.Root)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("cross-guild proof should not verify")
	}
}

func TestBuildTree_Deterministic(t *testing.T) {
	// Same inputs in different order should produce the same root
	// because leaves are sorted.
	commitments1 := []*big.Int{big.NewInt(100), big.NewInt(200), big.NewInt(300)}
	commitments2 := []*big.Int{big.NewInt(300), big.NewInt(100), big.NewInt(200)}

	tree1, err := BuildTree("guild-1", commitments1)
	if err != nil {
		t.Fatal(err)
	}
	tree2, err := BuildTree("guild-1", commitments2)
	if err != nil {
		t.Fatal(err)
	}
	if tree1.Root.Cmp(tree2.Root) != 0 {
		t.Fatalf("trees with same commitments in different order should have same root\n  tree1: %s\n  tree2: %s",
			tree1.Root, tree2.Root)
	}
}

func TestBuildTree_Empty(t *testing.T) {
	tree, err := BuildTree("guild-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if tree.Root.Cmp(big.NewInt(0)) != 0 {
		t.Fatal("empty tree root should be 0")
	}
}

func TestMembershipProof_JSON(t *testing.T) {
	commitments := []*big.Int{big.NewInt(111), big.NewInt(222)}
	tree, err := BuildTree("guild-1", commitments)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := Prove(tree, "guild-1", commitments[0], 1)
	if err != nil {
		t.Fatal(err)
	}

	data, err := json.Marshal(proof)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var decoded MembershipProof
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	ok, err := Verify(&decoded, tree.Root)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("round-tripped proof should verify")
	}
}

// TestCrossLanguageVectors produces deterministic test vectors that the
// TypeScript implementation must match exactly.
func TestCrossLanguageVectors(t *testing.T) {
	// Vector 1: Poseidon hash of two known field elements.
	a := big.NewInt(1)
	b := big.NewInt(2)
	h, err := poseidon.Hash([]*big.Int{a, b})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Poseidon(1, 2) = %s", h.Text(16))
	// This value must match circomlibjs poseidon([1n, 2n]).
	expected := "115cc0f5e7d690413df64c6b9662e9cf2a3617f2743245519e19607a4417189a"
	if h.Text(16) != expected {
		t.Fatalf("Poseidon(1,2) mismatch:\n  got:    %s\n  expect: %s", h.Text(16), expected)
	}

	// Vector 2: BytesToFieldElement of "guild-1".
	gfe := BytesToFieldElement([]byte("guild-1"))
	t.Logf("BytesToFE(\"guild-1\") = %s", gfe.Text(16))

	// Vector 3: Leaf hash using commitment-based input.
	commitment := big.NewInt(42)
	leaf, err := LeafHash("guild-1", commitment)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("LeafHash(\"guild-1\", 42) = %s", leaf.Text(16))

	// Vector 4: Full tree root with 3 commitments.
	commitments := []*big.Int{big.NewInt(100), big.NewInt(200), big.NewInt(300)}
	tree, err := BuildTree("test-guild", commitments)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Root(test-guild, [100,200,300]) = %s", tree.Root.Text(16))

	// Print all leaf hashes (sorted) for cross-language verification.
	for i, l := range tree.Leaves {
		t.Logf("  leaf[%d] = %s", i, l.Text(16))
	}
}

// TestExtendRoot_RoundTrip verifies that ExtendRoot correctly extends a
// natural-depth root to CircuitDepth (20) and that ProveExtended produces
// valid depth-20 proofs that verify against the extended root.
func TestExtendRoot_RoundTrip(t *testing.T) {
	commitments := []*big.Int{
		big.NewInt(111),
		big.NewInt(222),
		big.NewInt(333),
	}
	guildID := "extend-test-guild"

	tree, err := BuildTree(guildID, commitments)
	if err != nil {
		t.Fatalf("build tree: %v", err)
	}
	naturalDepth := tree.NaturalDepth()
	t.Logf("natural depth = %d, tree root = %s", naturalDepth, tree.Root.Text(16)[:16]+"...")

	if naturalDepth >= CircuitDepth {
		t.Fatalf("test requires a small tree (depth < %d), got depth %d", CircuitDepth, naturalDepth)
	}

	// ExtendRoot should produce a different root from the natural root.
	extendedRoot := ExtendRoot(tree.Root, naturalDepth)
	if extendedRoot.Cmp(tree.Root) == 0 {
		t.Fatal("extended root should differ from natural root when depth < CircuitDepth")
	}
	t.Logf("extended root = %s", extendedRoot.Text(16)[:16]+"...")

	// ExtendRoot should be deterministic.
	extendedRoot2 := ExtendRoot(tree.Root, naturalDepth)
	if extendedRoot.Cmp(extendedRoot2) != 0 {
		t.Fatal("ExtendRoot is not deterministic")
	}

	// ExtendRoot of an already-extended root (depth == CircuitDepth) should be identity.
	sameRoot := ExtendRoot(extendedRoot, CircuitDepth)
	if sameRoot.Cmp(extendedRoot) != 0 {
		t.Fatal("ExtendRoot at CircuitDepth should be identity")
	}

	// ProveExtended should produce depth-20 proofs for every member.
	for i, c := range commitments {
		proof, err := ProveExtended(tree, guildID, c, 1)
		if err != nil {
			t.Fatalf("ProveExtended for commitment %d: %v", i, err)
		}

		// Proof should have exactly CircuitDepth siblings and path bits.
		if len(proof.Siblings) != CircuitDepth {
			t.Fatalf("expected %d siblings, got %d", CircuitDepth, len(proof.Siblings))
		}
		if len(proof.PathBits) != CircuitDepth {
			t.Fatalf("expected %d path bits, got %d", CircuitDepth, len(proof.PathBits))
		}

		// The proof root should be the extended root.
		if proof.Root.Cmp(extendedRoot) != 0 {
			t.Fatalf("proof root != extended root for commitment %d", i)
		}

		// Padded path bits beyond natural depth should all be false (left child).
		for level := naturalDepth; level < CircuitDepth; level++ {
			if proof.PathBits[level] {
				t.Fatalf("padded path bit at level %d should be false", level)
			}
		}

		// Padded siblings beyond natural depth should be zero hashes.
		for level := naturalDepth; level < CircuitDepth; level++ {
			if proof.Siblings[level].Cmp(zeroHashes[level]) != 0 {
				t.Fatalf("padded sibling at level %d should be zeroHashes[%d]", level, level)
			}
		}

		// Manually verify the proof against the extended root by walking the path.
		current := new(big.Int).Set(proof.LeafHash)
		for j, sibling := range proof.Siblings {
			var left, right *big.Int
			if proof.PathBits[j] {
				left = sibling
				right = current
			} else {
				left = current
				right = sibling
			}
			h, err := poseidon.Hash([]*big.Int{left, right})
			if err != nil {
				t.Fatalf("hash at level %d: %v", j, err)
			}
			current = h
		}
		if current.Cmp(extendedRoot) != 0 {
			t.Fatalf("manual verification failed for commitment %d: got %s, want %s",
				i, current.Text(16)[:16], extendedRoot.Text(16)[:16])
		}
	}
}

func TestVerify_RejectsNoCommitment(t *testing.T) {
	// A proof with no identity commitment should be rejected.
	proof := &MembershipProof{
		GuildID:  "guild-1",
		LeafHash: big.NewInt(42),
		Root:     big.NewInt(42),
		Epoch:    1,
	}
	_, err := Verify(proof, big.NewInt(42))
	if err == nil {
		t.Fatal("expected error for proof without identity commitment")
	}
}
