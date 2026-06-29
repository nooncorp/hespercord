/**
 * Poseidon-based Merkle tree for ZK-friendly guild membership proofs.
 * Uses the BN254 (alt_bn128) field via circomlibjs Poseidon.
 *
 * This module must produce identical outputs to the Go implementation
 * at internal/merkle/poseidon_tree.go for the same inputs.
 *
 * All trees are commitment-based: leaves are Poseidon(guildId, identityCommitment)
 * where identityCommitment = Poseidon(identitySecret).
 */

// @ts-expect-error circomlibjs has no types
import { buildPoseidon } from 'circomlibjs'

// BN254 field prime (alt_bn128 scalar field order).
const FIELD_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617n

// Singleton Poseidon instance (lazy-initialized).
let poseidonInstance: any = null

async function getPoseidon() {
  if (!poseidonInstance) {
    poseidonInstance = await buildPoseidon()
  }
  return poseidonInstance
}

/**
 * Convert a byte array to a BN254 field element.
 * Interprets bytes as big-endian unsigned integer and reduces mod p.
 * Must match Go's BytesToFieldElement exactly.
 */
export function bytesToFieldElement(b: Uint8Array): bigint {
  let n = 0n
  for (const byte of b) {
    n = (n << 8n) | BigInt(byte)
  }
  return n % FIELD_PRIME
}

/**
 * Compute Poseidon hash of two field elements, returning a bigint.
 */
async function poseidonHash2(a: bigint, b: bigint): Promise<bigint> {
  const poseidon = await getPoseidon()
  const F = poseidon.F
  const hash = poseidon([a, b])
  return F.toObject(hash) as bigint
}

/**
 * Compute the leaf hash: Poseidon(guildIdFE, identityCommitment).
 * Domain-separated by guild_id to prevent cross-guild proof reuse.
 */
export async function leafHash(guildId: string, identityCommitment: bigint): Promise<bigint> {
  const gFE = bytesToFieldElement(new TextEncoder().encode(guildId))
  return poseidonHash2(gFE, identityCommitment)
}

export interface PoseidonMerkleTree {
  root: bigint
  leaves: bigint[]       // sorted leaf hashes (pre-padding)
  layers: bigint[][]     // each layer padded to even length; last is root
}

export interface MembershipProof {
  guild_id: string
  member_pub: string
  identity_commitment: string  // hex
  leaf_hash: string            // hex
  siblings: string[]           // hex array
  path_bits: boolean[]
  root: string                 // hex
  epoch: number
}

/**
 * Build a Poseidon Merkle tree from a guild's identity commitments.
 * Each commitment is Poseidon(identitySecret) for one guild member.
 */
export async function buildTree(guildId: string, commitments: bigint[]): Promise<PoseidonMerkleTree> {
  if (commitments.length === 0) {
    return { root: 0n, leaves: [], layers: [] }
  }

  const gFE = bytesToFieldElement(new TextEncoder().encode(guildId))

  // Compute leaf hashes: Poseidon(guild_id_fe, commitment)
  const leaves: bigint[] = []
  for (const c of commitments) {
    leaves.push(await poseidonHash2(gFE, c))
  }

  // Sort by numeric value (matches Go's sort.Slice with Cmp).
  leaves.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))

  // Build tree bottom-up.
  const layers: bigint[][] = []
  let current = [...leaves]

  while (current.length > 1) {
    // Pad to even by duplicating last element.
    if (current.length % 2 !== 0) {
      current.push(current[current.length - 1])
    }
    layers.push([...current])

    const next: bigint[] = []
    for (let i = 0; i < current.length; i += 2) {
      next.push(await poseidonHash2(current[i], current[i + 1]))
    }
    current = next
  }
  layers.push(current) // root layer

  return { root: current[0], leaves, layers }
}

/**
 * Generate a Merkle inclusion proof for a member identified by their
 * identity commitment.
 */
export async function prove(
  tree: PoseidonMerkleTree,
  guildId: string,
  identityCommitment: bigint,
  memberPub: string,
  epoch: number
): Promise<MembershipProof> {
  const leaf = await leafHash(guildId, identityCommitment)

  // Find leaf index in the first (padded) layer.
  let idx = -1
  if (tree.layers.length > 0) {
    idx = tree.layers[0].findIndex(l => l === leaf)
  }
  if (idx < 0) {
    throw new Error('commitment not in tree')
  }

  const siblings: bigint[] = []
  const pathBits: boolean[] = []

  for (let layerIdx = 0; layerIdx < tree.layers.length - 1; layerIdx++) {
    const layer = tree.layers[layerIdx]
    if (idx % 2 === 0) {
      siblings.push(layer[idx + 1])
      pathBits.push(false) // leaf is on left
    } else {
      siblings.push(layer[idx - 1])
      pathBits.push(true) // leaf is on right
    }
    idx = Math.floor(idx / 2)
  }

  return {
    guild_id: guildId,
    member_pub: memberPub,
    identity_commitment: identityCommitment.toString(16),
    leaf_hash: leaf.toString(16),
    siblings: siblings.map(s => s.toString(16)),
    path_bits: pathBits,
    root: tree.root.toString(16),
    epoch,
  }
}

/**
 * Verify a membership proof against an expected root.
 */
export async function verify(proof: MembershipProof, expectedRoot: bigint): Promise<boolean> {
  const commitment = BigInt('0x' + proof.identity_commitment)
  const leaf = await leafHash(proof.guild_id, commitment)
  if (leaf.toString(16) !== proof.leaf_hash) {
    return false
  }

  let current = leaf
  for (let i = 0; i < proof.siblings.length; i++) {
    const sibling = BigInt('0x' + proof.siblings[i])
    let left: bigint, right: bigint
    if (proof.path_bits[i]) {
      left = sibling
      right = current
    } else {
      left = current
      right = sibling
    }
    current = await poseidonHash2(left, right)
  }

  return current === expectedRoot
}

/**
 * Encode a proof as base64 JSON for the X-Membership-Proof header.
 */
export function encodeProof(proof: MembershipProof): string {
  return btoa(JSON.stringify(proof))
}

/**
 * Convert a bigint to a 32-byte big-endian Uint8Array.
 */
export function bigintToBytes(n: bigint): Uint8Array {
  const hex = n.toString(16).padStart(64, '0')
  const bytes = new Uint8Array(32)
  for (let i = 0; i < 32; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return bytes
}
