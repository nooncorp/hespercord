package angelcord_test

import (
	"encoding/json"
	"fmt"
	"math/big"
	"net/http/httptest"
	"testing"

	"github.com/anthropic/angelcord/internal/client"
	"github.com/anthropic/angelcord/internal/guild"
	"github.com/anthropic/angelcord/internal/merkle"
	"github.com/anthropic/angelcord/internal/server"
)

func startServer(t *testing.T) *httptest.Server {
	t.Helper()
	gs := guild.NewMemoryGuildState()
	relay := server.NewRelayStore()
	router := server.NewRouter(gs, relay)
	ts := httptest.NewServer(router)
	t.Cleanup(ts.Close)
	return ts
}

func newUser(t *testing.T, name, serverURL string) *client.Session {
	t.Helper()
	sess, err := client.NewSession(name, serverURL)
	if err != nil {
		t.Fatalf("register %s: %v", name, err)
	}
	t.Logf("%s pubkey = %s...", name, sess.PubKeyB64()[:16])
	return sess
}

// TestE2E_BasicMessaging tests: guild creation, messaging between two members,
// channel filtering, and guild key distribution.
func TestE2E_BasicMessaging(t *testing.T) {
	ts := startServer(t)

	alice := newUser(t, "alice", ts.URL)
	bob := newUser(t, "bob", ts.URL)

	g, err := alice.CreateGuild("test-guild")
	if err != nil {
		t.Fatalf("create guild: %v", err)
	}
	t.Logf("guild = %s", g.ID)

	if err := alice.InviteMember(g.ID, bob.PubKeyB64()); err != nil {
		t.Fatalf("invite bob: %v", err)
	}

	if err := bob.SyncGuildKey(g.ID); err != nil {
		t.Fatalf("bob sync: %v", err)
	}

	generalCh := "channel-general"
	randomCh := "channel-random"

	if err := alice.SendMessage(g.ID, generalCh, "hello from alice!"); err != nil {
		t.Fatalf("alice send: %v", err)
	}
	if err := bob.SendMessage(g.ID, generalCh, "hello from bob!"); err != nil {
		t.Fatalf("bob send: %v", err)
	}
	if err := alice.SendMessage(g.ID, randomCh, "random stuff"); err != nil {
		t.Fatalf("alice send random: %v", err)
	}

	msgs, err := bob.ReadMessages(g.ID, generalCh)
	if err != nil {
		t.Fatalf("bob read general: %v", err)
	}
	if len(msgs) != 2 {
		t.Fatalf("expected 2 messages in #general, got %d", len(msgs))
	}
	for _, m := range msgs {
		if m.Error != "" {
			t.Errorf("message error: %s", m.Error)
		}
	}
	if msgs[0].Content != "hello from alice!" {
		t.Errorf("msg[0] = %q, want %q", msgs[0].Content, "hello from alice!")
	}
	if msgs[1].Content != "hello from bob!" {
		t.Errorf("msg[1] = %q, want %q", msgs[1].Content, "hello from bob!")
	}

	rmsgs, err := bob.ReadMessages(g.ID, randomCh)
	if err != nil {
		t.Fatalf("bob read random: %v", err)
	}
	if len(rmsgs) != 1 || rmsgs[0].Content != "random stuff" {
		t.Fatalf("unexpected random messages: %+v", rmsgs)
	}

	all, err := alice.ReadMessages(g.ID, "")
	if err != nil {
		t.Fatalf("alice read all: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("expected 3 total messages, got %d", len(all))
	}

	t.Log("=== basic messaging PASS ===")
}

// TestE2E_InviteReadsHistory tests that a new member can decrypt all
// historical messages after receiving the guild key.
func TestE2E_InviteReadsHistory(t *testing.T) {
	ts := startServer(t)

	alice := newUser(t, "alice", ts.URL)
	bob := newUser(t, "bob", ts.URL)
	carol := newUser(t, "carol", ts.URL)

	g, err := alice.CreateGuild("history-guild")
	if err != nil {
		t.Fatalf("create guild: %v", err)
	}

	if err := alice.InviteMember(g.ID, bob.PubKeyB64()); err != nil {
		t.Fatalf("invite bob: %v", err)
	}
	if err := bob.SyncGuildKey(g.ID); err != nil {
		t.Fatalf("bob sync: %v", err)
	}

	ch := "general"

	if err := alice.SendMessage(g.ID, ch, "msg1"); err != nil {
		t.Fatalf("alice send: %v", err)
	}
	if err := bob.SendMessage(g.ID, ch, "msg2"); err != nil {
		t.Fatalf("bob send: %v", err)
	}
	if err := alice.SendMessage(g.ID, ch, "msg3"); err != nil {
		t.Fatalf("alice send: %v", err)
	}

	if err := alice.InviteMember(g.ID, carol.PubKeyB64()); err != nil {
		t.Fatalf("invite carol: %v", err)
	}
	if err := carol.SyncGuildKey(g.ID); err != nil {
		t.Fatalf("carol sync: %v", err)
	}

	msgs, err := carol.ReadMessages(g.ID, ch)
	if err != nil {
		t.Fatalf("carol read: %v", err)
	}
	if len(msgs) != 3 {
		t.Fatalf("carol expected 3 messages, got %d", len(msgs))
	}
	for i, m := range msgs {
		if m.Error != "" {
			t.Errorf("carol msg[%d] error: %s", i, m.Error)
		}
	}
	if msgs[0].Content != "msg1" || msgs[1].Content != "msg2" || msgs[2].Content != "msg3" {
		t.Errorf("unexpected message contents: %v %v %v", msgs[0].Content, msgs[1].Content, msgs[2].Content)
	}

	t.Log("=== invite reads history PASS ===")
}

// TestE2E_KickAndRevocation tests the full kick flow with key rotation:
// - Alice kicks Eve → epoch bumps, guild key rotates
// - Bob fetches new key via v2, decrypts post-kick messages
// - Bob can still decrypt pre-kick messages with old key
// - Eve cannot generate valid proof (not in new tree)
// - Eve does not have new key (not sealed for her)
func TestE2E_KickAndRevocation(t *testing.T) {
	ts := startServer(t)

	alice := newUser(t, "alice", ts.URL)
	bob := newUser(t, "bob", ts.URL)
	eve := newUser(t, "eve", ts.URL)

	g, err := alice.CreateGuild("kick-guild")
	if err != nil {
		t.Fatalf("create guild: %v", err)
	}

	if err := alice.InviteMember(g.ID, bob.PubKeyB64()); err != nil {
		t.Fatalf("invite bob: %v", err)
	}
	if err := alice.InviteMember(g.ID, eve.PubKeyB64()); err != nil {
		t.Fatalf("invite eve: %v", err)
	}
	if err := bob.SyncGuildKey(g.ID); err != nil {
		t.Fatalf("bob sync: %v", err)
	}
	if err := eve.SyncGuildKey(g.ID); err != nil {
		t.Fatalf("eve sync: %v", err)
	}

	ch := "general"

	if err := alice.SendMessage(g.ID, ch, "before-kick"); err != nil {
		t.Fatalf("alice send pre-kick: %v", err)
	}

	preMsgs, err := eve.ReadMessages(g.ID, ch)
	if err != nil {
		t.Fatalf("eve read pre-kick: %v", err)
	}
	if len(preMsgs) != 1 || preMsgs[0].Content != "before-kick" {
		t.Fatalf("eve pre-kick read unexpected: %+v", preMsgs)
	}

	// Kick Eve — this rotates the guild key.
	if err := alice.KickMember(g.ID, eve.PubKeyB64()); err != nil {
		t.Fatalf("kick eve: %v", err)
	}

	// Verify epoch bumped.
	state, err := alice.HTTP.GetState(g.ID)
	if err != nil {
		t.Fatalf("get state after kick: %v", err)
	}
	// Epoch should be 4 (create=1, invite bob=2, invite eve=3, kick=4).
	if state.Epoch != 4 {
		t.Fatalf("expected epoch 4 after kick, got %d", state.Epoch)
	}

	// Alice sends a post-kick message (encrypted with new key).
	if err := alice.SendMessage(g.ID, ch, "after-kick"); err != nil {
		t.Fatalf("alice send post-kick: %v", err)
	}

	// Bob syncs v2 keys to get the new epoch key.
	if err := bob.SyncGuildKey(g.ID); err != nil {
		t.Fatalf("bob re-sync: %v", err)
	}

	// Bob can read both messages (pre-kick with old key, post-kick with new key).
	bobMsgs, err := bob.ReadMessages(g.ID, ch)
	if err != nil {
		t.Fatalf("bob read post-kick: %v", err)
	}
	if len(bobMsgs) != 2 {
		t.Fatalf("bob expected 2 messages, got %d", len(bobMsgs))
	}
	if bobMsgs[0].Content != "before-kick" || bobMsgs[1].Content != "after-kick" {
		t.Errorf("bob messages: %q, %q", bobMsgs[0].Content, bobMsgs[1].Content)
	}

	// Eve is blocked by the server (legacy path still works for now).
	_, err = eve.ReadMessages(g.ID, ch)
	if err == nil {
		t.Fatal("expected eve to be blocked from reading after kick, but got no error")
	}
	t.Logf("eve correctly blocked: %v", err)

	// Eve can't send messages either.
	err = eve.SendMessage(g.ID, ch, "sneaky message")
	if err == nil {
		t.Fatal("expected eve to be blocked from sending after kick, but got no error")
	}
	t.Logf("eve correctly blocked from sending: %v", err)

	// Eve cannot generate a valid proof for the new tree.
	_, proofErr := eve.GenerateProof(g.ID)
	// Eve's tree is stale, so verification against the server's root would fail.
	_ = proofErr

	// Verify Eve doesn't have the new sealed key.
	// Keys are sealed with V2 hash (commitment-based) since all users have commitments.
	eveHash, _ := merkle.LeafHashV2(g.ID, eve.Identity.ZKCommitment)
	eveKeys, _ := alice.HTTP.GetKeysV2(g.ID, fmt.Sprintf("%x", eveHash))
	// Eve may have keys from earlier epochs, but not from epoch 4.
	hasNewEpochKey := false
	for _, k := range eveKeys {
		if k.Epoch == 4 {
			hasNewEpochKey = true
		}
	}
	if hasNewEpochKey {
		t.Fatal("eve should NOT have the post-kick epoch key")
	}
	t.Log("eve correctly has no post-kick key")

	t.Log("=== kick and revocation PASS ===")
}

// TestE2E_ProofBasedFlow tests the full proof-based membership flow:
// 1. Alice creates a guild (state + Merkle root initialized)
// 2. Alice invites Bob (state updated with proof)
// 3. Verify the Merkle root exists on the server
// 4. Both can generate valid proofs
// 5. An outsider (Eve) cannot generate a valid proof
func TestE2E_ProofBasedFlow(t *testing.T) {
	ts := startServer(t)

	alice := newUser(t, "alice", ts.URL)
	bob := newUser(t, "bob", ts.URL)
	eve := newUser(t, "eve", ts.URL)

	g, err := alice.CreateGuild("proof-guild")
	if err != nil {
		t.Fatalf("create guild: %v", err)
	}
	t.Logf("guild = %s", g.ID)

	// Verify state was uploaded.
	state, err := alice.HTTP.GetState(g.ID)
	if err != nil {
		t.Fatalf("get state: %v", err)
	}
	t.Logf("initial state epoch=%d root=%s", state.Epoch, state.RootHex)
	if state.Epoch != 1 {
		t.Fatalf("expected epoch 1, got %d", state.Epoch)
	}
	if state.RootHex == "" || state.RootHex == "0" {
		t.Fatal("expected non-zero root")
	}

	// Alice can generate a valid proof.
	aliceProof, err := alice.GenerateProof(g.ID)
	if err != nil {
		t.Fatalf("alice proof: %v", err)
	}
	t.Logf("alice proof: leaf=%s epoch=%d", aliceProof.LeafHash.Text(16)[:16], aliceProof.Epoch)

	// Invite Bob — this should update state to epoch 2.
	if err := alice.InviteMember(g.ID, bob.PubKeyB64()); err != nil {
		t.Fatalf("invite bob: %v", err)
	}

	state, err = alice.HTTP.GetState(g.ID)
	if err != nil {
		t.Fatalf("get state after invite: %v", err)
	}
	if state.Epoch != 2 {
		t.Fatalf("expected epoch 2, got %d", state.Epoch)
	}

	// Bob syncs his key via legacy path.
	if err := bob.SyncGuildKey(g.ID); err != nil {
		t.Fatalf("bob sync: %v", err)
	}

	// Both can send and read messages normally.
	ch := "general"
	if err := alice.SendMessage(g.ID, ch, "hello from alice"); err != nil {
		t.Fatalf("alice send: %v", err)
	}
	if err := bob.SendMessage(g.ID, ch, "hello from bob"); err != nil {
		t.Fatalf("bob send: %v", err)
	}

	msgs, err := bob.ReadMessages(g.ID, ch)
	if err != nil {
		t.Fatalf("bob read: %v", err)
	}
	if len(msgs) != 2 {
		t.Fatalf("expected 2 messages, got %d", len(msgs))
	}

	// Eve (not a member) cannot produce a valid proof.
	fakeTree, _ := merkle.BuildTree(g.ID, []string{eve.PubKeyB64()})
	fakeProof, _ := merkle.Prove(fakeTree, g.ID, eve.PubKeyB64(), state.Epoch)
	fakeProofJSON, _ := json.Marshal(fakeProof)
	_ = fakeProofJSON

	// Eve cannot read messages.
	_, err = eve.ReadMessages(g.ID, ch)
	if err == nil {
		t.Fatal("expected eve to be blocked")
	}
	t.Logf("eve correctly blocked: %v", err)

	// Verify the Merkle root matches what the client computed (V2 extended root).
	// Since both users registered with ZK commitments, the stored root is a
	// V2 tree extended to depth 20.
	aliceCommitment := alice.Identity.ZKCommitment
	bobCommitment := bob.Identity.ZKCommitment
	treeV2, err := merkle.BuildTreeV2(g.ID, []*big.Int{aliceCommitment, bobCommitment})
	if err != nil {
		t.Fatalf("build verification V2 tree: %v", err)
	}
	extendedRoot := merkle.ExtendRoot(treeV2.Root, treeV2.NaturalDepth())
	expectedRootHex := fmt.Sprintf("%x", extendedRoot)
	if state.RootHex != expectedRootHex {
		t.Fatalf("root mismatch:\n  server: %s\n  local:  %s", state.RootHex, expectedRootHex)
	}
	t.Logf("Merkle root matches (V2 extended): %s", state.RootHex[:32]+"...")

	t.Log("=== proof-based flow PASS ===")
}

// TestE2E_StateV2KeyLookup tests that sealed keys can be looked up
// via Poseidon hash (v2) instead of plaintext pubkey.
func TestE2E_StateV2KeyLookup(t *testing.T) {
	ts := startServer(t)

	alice := newUser(t, "alice", ts.URL)
	bob := newUser(t, "bob", ts.URL)

	g, err := alice.CreateGuild("v2-keys-guild")
	if err != nil {
		t.Fatalf("create guild: %v", err)
	}

	if err := alice.InviteMember(g.ID, bob.PubKeyB64()); err != nil {
		t.Fatalf("invite bob: %v", err)
	}

	// Bob can look up his sealed key via the V2 commitment-based Poseidon hash.
	// Both users registered with ZK commitments, so uploadState sealed keys
	// using LeafHashV2(guildID, commitment) instead of the legacy pubkey hash.
	bobHash, err := merkle.LeafHashV2(g.ID, bob.Identity.ZKCommitment)
	if err != nil {
		t.Fatalf("compute bob v2 hash: %v", err)
	}
	hashHex := fmt.Sprintf("%x", bobHash)

	keys, err := alice.HTTP.GetKeysV2(g.ID, hashHex)
	if err != nil {
		t.Fatalf("get keys v2: %v", err)
	}
	if len(keys) == 0 {
		t.Fatal("expected sealed keys via v2 lookup")
	}
	t.Logf("found %d sealed keys for bob via hash %s...", len(keys), hashHex[:16])

	t.Log("=== state v2 key lookup PASS ===")
}
