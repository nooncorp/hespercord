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
	tree, err := BuildTree("guild-1", []string{"alice-pub"})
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
	proof, err := Prove(tree, "guild-1", "alice-pub", 1)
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
	tree, err := BuildTree("guild-1", []string{"alice-pub", "bob-pub"})
	if err != nil {
		t.Fatal(err)
	}
	if len(tree.Leaves) != 2 {
		t.Fatalf("expected 2 leaves, got %d", len(tree.Leaves))
	}

	// Both members should produce valid proofs.
	for _, member := range []string{"alice-pub", "bob-pub"} {
		proof, err := Prove(tree, "guild-1", member, 1)
		if err != nil {
			t.Fatalf("prove %s: %v", member, err)
		}
		ok, err := Verify(proof, tree.Root)
		if err != nil {
			t.Fatalf("verify %s: %v", member, err)
		}
		if !ok {
			t.Fatalf("proof for %s should verify", member)
		}
	}
}

func TestBuildTree_ThreeMembers(t *testing.T) {
	// Odd number of members triggers leaf duplication.
	tree, err := BuildTree("guild-1", []string{"alice", "bob", "carol"})
	if err != nil {
		t.Fatal(err)
	}
	if len(tree.Leaves) != 3 {
		t.Fatalf("expected 3 leaves, got %d", len(tree.Leaves))
	}

	for _, member := range []string{"alice", "bob", "carol"} {
		proof, err := Prove(tree, "guild-1", member, 1)
		if err != nil {
			t.Fatalf("prove %s: %v", member, err)
		}
		ok, err := Verify(proof, tree.Root)
		if err != nil {
			t.Fatalf("verify %s: %v", member, err)
		}
		if !ok {
			t.Fatalf("proof for %s should verify", member)
		}
	}
}

func TestBuildTree_ManyMembers(t *testing.T) {
	members := make([]string, 20)
	for i := range members {
		members[i] = string(rune('A'+i)) + "-pub"
	}
	tree, err := BuildTree("big-guild", members)
	if err != nil {
		t.Fatal(err)
	}

	for _, m := range members {
		proof, err := Prove(tree, "big-guild", m, 1)
		if err != nil {
			t.Fatalf("prove %s: %v", m, err)
		}
		ok, err := Verify(proof, tree.Root)
		if err != nil {
			t.Fatalf("verify %s: %v", m, err)
		}
		if !ok {
			t.Fatalf("proof for %s should verify", m)
		}
	}
}

func TestVerify_RejectsWrongRoot(t *testing.T) {
	tree, err := BuildTree("guild-1", []string{"alice", "bob"})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := Prove(tree, "guild-1", "alice", 1)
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
	tree, err := BuildTree("guild-1", []string{"alice", "bob"})
	if err != nil {
		t.Fatal(err)
	}

	_, err = Prove(tree, "guild-1", "eve", 1)
	if err == nil {
		t.Fatal("expected error for non-member")
	}
}

func TestVerify_RejectsCrossGuild(t *testing.T) {
	tree1, err := BuildTree("guild-1", []string{"alice", "bob"})
	if err != nil {
		t.Fatal(err)
	}
	tree2, err := BuildTree("guild-2", []string{"alice", "bob"})
	if err != nil {
		t.Fatal(err)
	}

	// Proof from guild-1 should not verify against guild-2's root.
	proof, err := Prove(tree1, "guild-1", "alice", 1)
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
	tree1, err := BuildTree("guild-1", []string{"alice", "bob", "carol"})
	if err != nil {
		t.Fatal(err)
	}
	tree2, err := BuildTree("guild-1", []string{"carol", "alice", "bob"})
	if err != nil {
		t.Fatal(err)
	}
	if tree1.Root.Cmp(tree2.Root) != 0 {
		t.Fatalf("trees with same members in different order should have same root\n  tree1: %s\n  tree2: %s",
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
	tree, err := BuildTree("guild-1", []string{"alice", "bob"})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := Prove(tree, "guild-1", "alice", 1)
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

	// Vector 3: Leaf hash of ("guild-1", "alice-pub").
	leaf, err := LeafHash("guild-1", "alice-pub")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("LeafHash(\"guild-1\", \"alice-pub\") = %s", leaf.Text(16))

	// Vector 4: Full tree root with 3 members.
	tree, err := BuildTree("test-guild", []string{"alice", "bob", "carol"})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Root(test-guild, [alice,bob,carol]) = %s", tree.Root.Text(16))

	// Print all leaf hashes (sorted) for cross-language verification.
	for i, l := range tree.Leaves {
		t.Logf("  leaf[%d] = %s", i, l.Text(16))
	}
}
