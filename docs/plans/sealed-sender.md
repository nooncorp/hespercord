# Sealed Sender with Nullifier-Based Rate Limiting

## Context

Every guild request currently sends `X-PubKey` (plaintext Ed25519 pubkey) and
`X-Membership-Proof` (which also contains `member_pub` in plaintext). The
server knows exactly who sent each message, when, and to which guild. This is
the largest metadata leak in the system.

We replace this with a Groth16 ZK proof: the client proves "I know a secret
whose commitment is a leaf in this guild's Merkle tree" without revealing which
leaf. A nullifier scheme gives the server a per-time-bucket anonymous
identifier for rate limiting and metering.

## Design

### Identity commitment (Semaphore-style)

Proving "I know the Ed25519 private key behind this pubkey" in a ZK circuit
requires elliptic curve scalar multiplication — millions of constraints, not
feasible. Instead we use a Semaphore-style identity secret:

1. `identity_secret = Poseidon(BytesToFieldElement("hespercord-zk" || ed25519_seed))`
   — deterministic from existing key, no new secret
2. `identity_commitment = Poseidon(identity_secret)` — public, stored alongside
   user's pubkey
3. Merkle leaf = `Poseidon(guildID_fe, identity_commitment)` — domain-separated

The identity commitment is stored in the `users` table (it's a one-way hash;
the server cannot recover the secret from it). Inviters fetch the invitee's
commitment to build the Merkle tree.

### Nullifier scheme

- `nullifier_scope = Poseidon(guildID_fe, time_bucket)` where
  `time_bucket = floor(unix_timestamp / bucket_duration)`
- `nullifier = Poseidon(identity_secret, nullifier_scope)` — deterministic per
  (user, guild, time-bucket)
- Within a bucket: same user = same nullifier → server can count messages per
  anonymous member → rate limiting
- Across buckets: different nullifier → unlinkable
- Metering: count distinct nullifiers per period = distinct active users

Bucket duration is configurable server-side (default: 60s). Server accepts
current bucket and previous bucket (clock skew tolerance).

### Circuit (Circom)

```
Private: identitySecret, siblings[20], pathIndices[20]
Public:  root, guildId, nullifierScope
Output:  nullifier

1. commitment = Poseidon(identitySecret)
2. leaf = Poseidon(guildId, commitment)
3. Walk Merkle path from leaf to root using siblings + pathIndices
4. Assert computed root == public root
5. nullifier = Poseidon(identitySecret, nullifierScope)
```

~7,000 constraints (23 Poseidon hashes). Depth 20 supports up to ~1M members.

### Wire protocol

**Before:** `X-PubKey` + `X-Membership-Proof` headers on every guild request

**After:** `X-Sealed-Sender` header containing:
```json
{
  "proof": { "pi_a": [...], "pi_b": [...], "pi_c": [...] },
  "public_signals": ["nullifier", "root", "guildId", "nullifierScope"],
  "nullifier": "hex",
  "guild_id": "...",
  "epoch": 3
}
```

No pubkey anywhere. Non-guild endpoints (DMs, user reg, pre-keys) keep existing
auth unchanged.

### Proof verification

Use `github.com/iden3/go-rapidsnark/verifier` — pure Go, verifies
snarkjs-generated Groth16 proofs directly with no format conversion.

### Migration

Dual-mode: server accepts both `X-Membership-Proof` (legacy) and
`X-Sealed-Sender` (new). Go CLI stays on legacy initially. Web client switches
to sealed sender. Remove legacy path after migration.

---

## Implementation Phases

### Phase 1: Identity commitment scheme

**New files:**
- `internal/crypto/identity_commitment.go` — `DeriveIdentitySecret(seed) *big.Int`,
  `IdentityCommitment(secret) *big.Int`
- `internal/crypto/identity_commitment_test.go` — test vectors
- `web/src/lib/zk-identity.ts` — same derivation in TS

**Modify:**
- `internal/crypto/keys.go` — add `ZKSecret *big.Int`, `ZKCommitment *big.Int`
  to `Identity`, populate in `GenerateIdentity()` and any reconstruction path
- `internal/merkle/poseidon_tree.go` — add `LeafHashV2(guildID string,
  commitment *big.Int)` and `BuildTreeV2(guildID string, commitments []*big.Int)`
- `internal/merkle/poseidon_tree_test.go` — v2 tree tests + cross-language vectors
- `web/src/lib/poseidon-merkle.ts` — add `leafHashV2()`, `buildTreeV2()`
- `internal/protocol/types.go` — add `IdentityCommitment string` to
  `RegisterRequest`
- `internal/server/db.go` — add `identity_commitment TEXT` column to `users`;
  update `RegisterUser` to accept and store it
- `internal/server/relay.go` — update in-memory `RegisterUser`

### Phase 2: Circuit and build pipeline

**New files:**
- `circuits/sealed_sender.circom` — the Circom circuit (see design above)
- `circuits/package.json` — circomlib dependency
- `circuits/build.sh` — compile circuit, download powers-of-tau, run phase 2
  trusted setup, export verification key
- `circuits/build/verification_key.json` — checked into repo after build

**Build outputs (gitignored except VK):**
- `sealed_sender.wasm` — witness calculator for client-side proving
- `sealed_sender_final.zkey` — proving key, served as static asset

### Phase 3: Server-side verification and nullifier tracking

**New files:**
- `internal/zkverify/verifier.go` — wraps go-rapidsnark verifier, embeds
  verification key, exposes `VerifySealedSender(proofJSON, pubSignalsJSON) error`
- `internal/crypto/nullifier.go` — `ComputeNullifierScope()`, `TimeBucket()`

**Modify:**
- `go.mod` — add `github.com/iden3/go-rapidsnark`
- `internal/server/db.go` — add `nullifier_usage` table
  (`nullifier, nullifier_scope, guild_id, used_at, count`); add
  `RecordNullifier()`, `CheckNullifierRate()` to Storage interface
- `internal/server/relay.go` — in-memory nullifier tracking
- `internal/protocol/types.go` — add `SealedSenderProof` struct
- `internal/server/server.go`:
  - Add `checkSealedSender(guildID string, r *http.Request) (nullifier string, ok bool)`
  - Modify each handler that calls `checkMembership` to try `checkSealedSender`
    first, fall back to legacy (`getGuild`, `invite`, `sendMessage`,
    `getMessages`, `uploadAvatar`, `getAvatars`)
  - `updateState` inline proof: add sealed sender path in `verifyProofFromJSON`
- `internal/server/ws.go` — `verifySubscribe` tries sealed sender proof first

### Phase 4: Web client proof generation

**New files:**
- `web/src/lib/sealed-sender.ts` — `loadCircuitArtifacts()`,
  `generateSealedSenderProof()`, proof cache keyed by (guild, root, timeBucket)

**Modify:**
- `web/package.json` — add `snarkjs` dependency
- `web/src/stores/auth.ts` — derive identity secret/commitment during signup
  and key unlock; include commitment in signup request
- `web/src/stores/guilds.ts`:
  - `syncGuildKey` / state upload: include commitments map in encrypted state
    blob; use `buildTreeV2` when commitments available
  - Proof generation: call `generateSealedSenderProof()` instead of `prove()`
  - Cache sealed proof; regenerate on epoch change or time bucket rollover
- `web/src/lib/api.ts` — add `setSealedSenderProof()`; `fetchJSON` attaches
  `X-Sealed-Sender` header instead of `X-Membership-Proof` when sealed proof
  is set
- `web/src/lib/ws.ts` — pass sealed proof in WS subscribe message
- `cmd/server/main.go` — serve `circuits/build/` as static assets at `/zk/`
  for web client to fetch WASM + zkey

### Phase 5: State migration and client integration

**Modify:**
- `internal/client/session.go` — compute identity commitment; include in
  registration; include commitments in encrypted state blobs; use v2 tree when
  commitments present (CLI keeps legacy proof for now)
- `web/src/stores/guilds.ts` — encrypted state blob gains `commitments` map
  (`{ pubkey: hex_commitment }`) and `tree_version: 2`; clients with v2 support
  rebuild trees from commitments; clients without v2 use legacy leaves
- Sealed key recipient hash: stays as `Poseidon(guildID, commitment)` (was
  `Poseidon(guildID, memberPub)`); both client and server v2 paths compute
  hashes using commitments
- `e2e_test.go` — add sealed sender tests (pre-compute proofs via snarkjs CLI
  subprocess or embed test proofs); keep legacy tests passing

---

## Open decisions

1. **Bucket duration**: 60s default. Shorter = finer rate limiting but more
   proofs. Configurable server-side.
2. **Rate limit**: 30 messages per nullifier per bucket as starting point.
3. **Circuit depth**: 20 (supports ~1M members). Could also compile a depth-10
   variant for faster proofs on small guilds.
4. **Proof artifact delivery**: lazy-load WASM (~500KB) and zkey (~2-5MB) from
   server on first guild action, or bundle in web build. Lazy-load is better
   for initial page load.
5. **Go CLI sealed sender**: deferred. CLI keeps legacy auth until we add a
   snarkjs subprocess integration or Go-native prover.
6. **Avatar upload**: stays on legacy auth (infrequent, already encrypted,
   minor leak compared to per-message identity). Can be revisited.

## Verification

1. Cross-language test vectors: derive identity_secret and commitment from a
   fixed Ed25519 seed in both Go and TS; assert identical hex output.
2. Circuit tests (circom_tester): valid proof verifies, wrong secret fails,
   same secret+scope → same nullifier, different scope → different nullifier.
3. Round-trip: generate proof in snarkjs, verify in go-rapidsnark.
4. E2E: two web clients in a guild, one sends with sealed sender, server
   verifies, other client decrypts and verifies inner signature.
5. Rate limiting: exceed bucket limit, assert 429.
6. Migration: mix of legacy (CLI) and sealed sender (web) clients in same guild.
