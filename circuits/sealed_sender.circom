pragma circom 2.1.6;

include "node_modules/circomlib/circuits/poseidon.circom";

// SealedSender proves that the prover knows an identity secret whose
// Poseidon commitment is a leaf in a Merkle tree with a known root,
// without revealing which leaf.
//
// This is a Semaphore-style membership proof augmented with a nullifier
// for rate-limiting and metering on the server side.
//
// Private inputs:
//   identitySecret  - the user's private ZK identity scalar (never transmitted)
//   siblings[depth] - Merkle path sibling hashes
//   pathIndices[depth] - 0 if sibling is on the right, 1 if on the left
//
// Public inputs:
//   root            - current Merkle root (from server state)
//   guildId         - guild field element (BytesToFieldElement(guildID string))
//   nullifierScope  - Poseidon(guildId, timeBucket) for anonymous rate-limiting
//
// Public outputs:
//   nullifier       - Poseidon(identitySecret, nullifierScope)
//                     Same user + same scope = same nullifier (linkable within scope)
//                     Different scope = different nullifier (unlinkable across scopes)
//
// Constraint estimate: ~7,000 (23 Poseidon hashes for depth 20)
template SealedSender(depth) {
    // ---- private inputs ----
    signal input identitySecret;
    signal input siblings[depth];
    signal input pathIndices[depth]; // 0 = sibling on right, 1 = sibling on left

    // ---- public inputs ----
    signal input root;
    signal input guildId;
    signal input nullifierScope;

    // ---- public output ----
    signal output nullifier;

    // Step 1: Compute identity commitment = Poseidon(identitySecret)
    component commitHasher = Poseidon(1);
    commitHasher.inputs[0] <== identitySecret;
    signal identityCommitment <== commitHasher.out;

    // Step 2: Compute leaf hash = Poseidon(guildId, identityCommitment)
    component leafHasher = Poseidon(2);
    leafHasher.inputs[0] <== guildId;
    leafHasher.inputs[1] <== identityCommitment;
    signal leaf <== leafHasher.out;

    // Step 3: Merkle path verification
    // Walk from leaf to root using siblings and path direction bits.
    signal computedPath[depth + 1];
    computedPath[0] <== leaf;

    component hashers[depth];

    for (var i = 0; i < depth; i++) {
        // pathIndices[i] must be binary.
        pathIndices[i] * (1 - pathIndices[i]) === 0;

        hashers[i] = Poseidon(2);

        // If pathIndices[i] == 0: current is left child, sibling is right child.
        //   hashers[i].inputs[0] = computedPath[i]
        //   hashers[i].inputs[1] = siblings[i]
        //
        // If pathIndices[i] == 1: sibling is left child, current is right child.
        //   hashers[i].inputs[0] = siblings[i]
        //   hashers[i].inputs[1] = computedPath[i]
        //
        // Implemented with linear combination to avoid branching in a circuit:
        //   left  = computedPath[i] + pathIndices[i] * (siblings[i] - computedPath[i])
        //   right = siblings[i]     + pathIndices[i] * (computedPath[i] - siblings[i])
        hashers[i].inputs[0] <== computedPath[i] + pathIndices[i] * (siblings[i] - computedPath[i]);
        hashers[i].inputs[1] <== siblings[i] + pathIndices[i] * (computedPath[i] - siblings[i]);
        computedPath[i + 1] <== hashers[i].out;
    }

    // Step 4: Verify computed root matches expected root.
    root === computedPath[depth];

    // Step 5: Compute nullifier = Poseidon(identitySecret, nullifierScope)
    component nullifierHasher = Poseidon(2);
    nullifierHasher.inputs[0] <== identitySecret;
    nullifierHasher.inputs[1] <== nullifierScope;
    nullifier <== nullifierHasher.out;
}

// Main component with depth = 20 (supports up to 2^20 = ~1M members per guild).
// Public signals: [root, guildId, nullifierScope] — these are verified by server.
// nullifier is a public output.
component main {public [root, guildId, nullifierScope]} = SealedSender(20);
