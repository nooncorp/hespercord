# Guild Membership on Solana

Move the authoritative source of guild membership state from the relay's SQLite
database to a Solana program, so no single server can unilaterally censor
membership changes.

## What goes on-chain (minimum viable)

- **Guild account**: guild ID, current Poseidon Merkle root, current epoch,
  governance parameters (who can invite/kick).
- **State transitions**: invite or kick = a Solana instruction that updates the
  root and increments the epoch.

The relay continues to store encrypted message blobs, sealed key bundles, and
encrypted state blobs. Only the membership root and epoch move on-chain.

## What's necessarily public on Solana

- The Merkle root (opaque 32 bytes — doesn't reveal members by itself).
- **The transaction submitter's wallet address.** Whoever signs the Solana
  transaction is publicly visible. If Alice invites Bob, Alice's wallet is on
  the transaction.
- Transaction timing and frequency.

## What stays hidden

- Member identities behind Poseidon hashes (same as the relay model today).
- Guild name, channels, content (all encrypted, stored on the relay).
- Who was invited/kicked (the new root doesn't reveal the delta).

## Practical path (no ZK)

The Solana program validates:
- The submitter is authorized (their pubkey is in the current member set — this
  reveals the submitter's identity on-chain).
- The epoch increments.
- The root changed.

This gives censorship resistance without ZK engineering burden. The relay can't
unilaterally mutate membership. The tradeoff is that state-change submitters are
visible on-chain.

## ZK state transitions (harder, better privacy)

A ZK proof of valid state transition would let the program verify "R1 → R2 is a
valid single-leaf insert/delete by an authorized member" without learning who
submitted it or who was added/removed.

**Circuit**: given old root R1 and new root R2, prove that R2 differs from R1
by exactly one leaf insertion/deletion, that the leaf is a valid
`Poseidon(guildID, pubkey)` hash, and that the prover is authorized (their key
is a leaf under R1). Roughly 20–50k constraints depending on tree depth.

**Verification on Solana**: Groth16 over BN254 — Solana has `alt_bn128`
precompiles for pairing checks. Proof verification costs ~200–300k compute
units. Light Protocol and others have deployed Groth16 verifiers on Solana.
This part is solved.

**Proof generation**: with rapidsnark or snarkjs WASM, a circuit of this size
takes a few seconds on a modern machine. Feasible but not instant.

**Remaining problems**:
- **Transaction submitter**: even with a ZK proof, the wallet that submits the
  Solana transaction is public. A relayer network (nodes that submit on behalf
  of users) would break the link between user identity and wallet. This is
  additional infrastructure.
- **Cost**: every invite/kick costs a transaction fee plus rent for account
  storage.
- **Engineering effort**: writing the Circom circuit, the Solana program, and
  the client-side proof pipeline is months of work and needs careful auditing.

## Recommendation

Start with the non-ZK version (Merkle root on-chain, submitter visible). It
gives censorship-resistant membership with moderate effort. Layer ZK on top
later if the submitter-visibility leak matters enough to justify the
engineering.
