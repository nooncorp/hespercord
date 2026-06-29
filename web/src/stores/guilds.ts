import { create } from 'zustand'
import * as api from '../lib/api'
import {
  generateGuildKey,
  sealKey,
  unsealKey,
  encryptMessage,
  decryptMessage,
  edPublicToX25519,
  selfECDHKey,
  toBase64,
  fromBase64,
} from '../lib/crypto'
import {
  buildTree,
  prove,
  leafHash,
  encodeProof,
  type PoseidonMerkleTree,
  type MembershipProof,
} from '../lib/poseidon-merkle'
import { deriveIdentityCommitment } from '../lib/crypto'
import { sha256 } from '@noble/hashes/sha2.js'
import { useAuthStore } from './auth'
import { wsClient } from '../lib/ws'

function channelId(guildId: string, name: string): string {
  const hash = sha256(new TextEncoder().encode(`${guildId}:${name}`))
  const hex = Array.from(hash.slice(0, 16), b => b.toString(16).padStart(2, '0')).join('')
  return `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20,32)}`
}

interface Channel {
  id: string
  name: string
}

interface GuildState {
  guilds: api.Guild[]
  selectedGuildId: string | null
  selectedChannelId: string | null
  channels: Record<string, Channel[]> // guildId -> channels (client-local)
  guildKeys: Record<string, Uint8Array> // guildId -> symmetric key (current epoch)
  guildKeysByEpoch: Record<string, Record<number, Uint8Array>> // guildId -> epoch -> key
  avatarUrlsByGuild: Record<string, Record<string, string>> // guildId -> memberPub -> avatar URL
  merkleTrees: Record<string, PoseidonMerkleTree> // guildId -> tree
  guildMembers: Record<string, string[]> // guildId -> member pubkeys
  guildEpochs: Record<string, number> // guildId -> current epoch
  commitmentsByPub: Record<string, string> // pubKeyB64 -> hex identity commitment

  loadGuilds: () => Promise<void>
  selectGuild: (id: string) => void
  selectChannel: (id: string) => void
  createGuild: (name: string) => Promise<api.Guild>
  createChannel: (guildId: string, name: string) => void
  inviteMember: (guildId: string, pubKey: string) => Promise<void>
  kickMember: (guildId: string, pubKey: string) => Promise<void>
  syncGuildKey: (guildId: string) => Promise<void>
  loadGuildAvatars: (guildId: string) => Promise<void>
  getGuildKey: (guildId: string) => Uint8Array | null
  getAvatarUrl: (guildId: string, memberPub: string) => string | null
  refreshState: (guildId: string) => Promise<void>
}

/** Encrypt and upload the user's guild list blob. */
async function updateGuildsBlob(guildEpochs: Record<string, number>) {
  const identity = useAuthStore.getState().identity
  if (!identity) return
  const entries = Object.entries(guildEpochs).map(([guild_id, epoch]) => ({ guild_id, epoch }))
  const blob = JSON.stringify({ guilds: entries })
  const symKey = selfECDHKey(identity.xPriv, identity.xPub)
  const encrypted = encryptMessage(symKey, new TextEncoder().encode(blob))
  try {
    await api.putGuildsBlob(toBase64(encrypted))
  } catch { /* best-effort */ }
}

/** Resolve commitments for all members. Returns [commitments, allOk]. */
function resolveCommitments(
  members: string[],
  commitmentsByPub: Record<string, string>
): [bigint[], boolean] {
  const result: bigint[] = []
  for (const m of members) {
    const hex = commitmentsByPub[m]
    if (!hex) return [[], false]
    result.push(BigInt('0x' + hex))
  }
  return [result, true]
}

export const useGuildStore = create<GuildState>((set, get) => ({
  guilds: [],
  selectedGuildId: null,
  selectedChannelId: null,
  channels: {},
  guildKeys: {},
  guildKeysByEpoch: {},
  avatarUrlsByGuild: {},
  merkleTrees: {},
  guildMembers: {},
  guildEpochs: {},
  commitmentsByPub: {},

  loadGuilds: async () => {
    const identity = useAuthStore.getState().identity
    if (!identity) {
      set({ guilds: [] })
      return
    }

    try {
      const resp = await api.getGuildsBlob()
      const encrypted = fromBase64(resp.encrypted_blob_b64)
      const symKey = selfECDHKey(identity.xPriv, identity.xPub)
      const plaintext = decryptMessage(symKey, encrypted)
      const blob = JSON.parse(new TextDecoder().decode(plaintext))
      const guilds: api.Guild[] = []
      for (const entry of blob.guilds || []) {
        try {
          const g = await api.getGuild(entry.guild_id)
          guilds.push(g)
          wsClient.subscribe(g.id)
        } catch { /* guild may no longer exist */ }
      }
      set({ guilds })
    } catch {
      set({ guilds: [] })
    }
  },

  selectGuild: (id: string) => {
    set({ selectedGuildId: id })
    const channels = get().channels[id]
    if (channels?.length) {
      set({ selectedChannelId: channels[0].id })
    } else {
      const generalId = channelId(id, 'general')
      set({
        selectedChannelId: generalId,
        channels: {
          ...get().channels,
          [id]: [{ id: generalId, name: 'general' }],
        },
      })
    }
    // Sync guild key in background
    get().syncGuildKey(id)
  },

  selectChannel: (id: string) => set({ selectedChannelId: id }),

  createGuild: async (name: string) => {
    const identity = useAuthStore.getState().identity
    if (!identity) throw new Error('Not authenticated')

    const guild = await api.createGuild(name)

    const guildKey = generateGuildKey()

    const myPub = toBase64(identity.edPub)
    const myCommitment = await deriveIdentityCommitment(identity.edPrivSeed)
    const members = [myPub]
    const commitments = [myCommitment]

    // Build commitment-based Poseidon Merkle tree and upload encrypted state.
    const tree = await buildTree(guild.id, commitments)
    const recipientHash = (await leafHash(guild.id, myCommitment)).toString(16)

    const commitmentMap: Record<string, string> = { [myPub]: myCommitment.toString(16) }
    const stateBlob = JSON.stringify({
      members,
      epoch: 1,
      guild_key_epoch: 1,
      commitments: commitmentMap,
    })
    const encryptedBlob = encryptMessage(guildKey, new TextEncoder().encode(stateBlob))

    const sealedV2: api.SealedKeyV2 = {
      recipient_hash: recipientHash,
      sealed_key_b64: toBase64(sealKey(guildKey, identity.xPriv, identity.xPub)),
      sealer_pub: toBase64(identity.edPub),
      epoch: 1,
    }

    await api.updateState(guild.id, {
      new_root_hex: tree.root.toString(16),
      new_epoch: 1,
      encrypted_blob_b64: toBase64(encryptedBlob),
      sealed_keys: [sealedV2],
      proof: null,
    })

    set({
      merkleTrees: { ...get().merkleTrees, [guild.id]: tree },
      guildMembers: { ...get().guildMembers, [guild.id]: members },
      guildEpochs: { ...get().guildEpochs, [guild.id]: 1 },
      commitmentsByPub: { ...get().commitmentsByPub, ...commitmentMap },
    })

    const generalId = channelId(guild.id, 'general')
    wsClient.subscribe(guild.id)
    const newEpochs = { ...get().guildEpochs, [guild.id]: 1 }
    set({
      guilds: [...get().guilds, guild],
      guildKeys: { ...get().guildKeys, [guild.id]: guildKey },
      guildKeysByEpoch: {
        ...get().guildKeysByEpoch,
        [guild.id]: { ...get().guildKeysByEpoch[guild.id], 1: guildKey },
      },
      channels: {
        ...get().channels,
        [guild.id]: [{ id: generalId, name: 'general' }],
      },
    })
    updateGuildsBlob(newEpochs)
    return guild
  },

  createChannel: (guildId: string, name: string) => {
    const id = channelId(guildId, name)
    const existing = get().channels[guildId] || []
    set({
      channels: {
        ...get().channels,
        [guildId]: [...existing, { id, name }],
      },
    })
  },

  inviteMember: async (guildId: string, pubKey: string) => {
    const identity = useAuthStore.getState().identity
    if (!identity) throw new Error('Not authenticated')

    const guildKey = get().guildKeys[guildId]
    if (!guildKey) throw new Error('No guild key')

    // Update encrypted state with new member.
    const currentMembers = get().guildMembers[guildId] || []
    const newMembers = [...currentMembers, pubKey]
    const currentEpoch = get().guildEpochs[guildId] || 0
    const newEpoch = currentEpoch + 1

    try {
      const [commitments, allOk] = resolveCommitments(newMembers, get().commitmentsByPub)
      if (!allOk) throw new Error('Not all members have identity commitments')

      const tree = await buildTree(guildId, commitments)

      // Generate proof for ourselves against the current tree.
      const myCommitment = await deriveIdentityCommitment(identity.edPrivSeed)
      let proofData: MembershipProof | null = null
      const oldTree = get().merkleTrees[guildId]
      if (oldTree) {
        try {
          proofData = await prove(oldTree, guildId, myCommitment, toBase64(identity.edPub), currentEpoch)
        } catch { /* no proof available */ }
      }

      // Seal key for all members using commitment-based recipient hash.
      const sealedKeys: api.SealedKeyV2[] = []
      for (let i = 0; i < newMembers.length; i++) {
        try {
          const memberXPub = edPublicToX25519(fromBase64(newMembers[i]))
          const s = sealKey(guildKey, identity.xPriv, memberXPub)
          const hash = (await leafHash(guildId, commitments[i])).toString(16)
          sealedKeys.push({
            recipient_hash: hash,
            sealed_key_b64: toBase64(s),
            sealer_pub: toBase64(identity.edPub),
            epoch: newEpoch,
          })
        } catch { /* skip invalid member */ }
      }

      const commitmentMap: Record<string, string> = {}
      for (let i = 0; i < newMembers.length; i++) {
        commitmentMap[newMembers[i]] = commitments[i].toString(16)
      }
      const stateBlob = JSON.stringify({
        members: newMembers,
        epoch: newEpoch,
        guild_key_epoch: newEpoch,
        commitments: commitmentMap,
      })
      const encryptedBlob = encryptMessage(guildKey, new TextEncoder().encode(stateBlob))

      await api.updateState(guildId, {
        new_root_hex: tree.root.toString(16),
        new_epoch: newEpoch,
        encrypted_blob_b64: toBase64(encryptedBlob),
        sealed_keys: sealedKeys,
        proof: proofData,
      })

      const newEpochs = { ...get().guildEpochs, [guildId]: newEpoch }
      set({
        merkleTrees: { ...get().merkleTrees, [guildId]: tree },
        guildMembers: { ...get().guildMembers, [guildId]: newMembers },
        guildEpochs: newEpochs,
        commitmentsByPub: { ...get().commitmentsByPub, ...commitmentMap },
      })
      updateGuildsBlob(newEpochs)
    } catch { /* state update is best-effort */ }
  },

  kickMember: async (guildId: string, pubKey: string) => {
    const identity = useAuthStore.getState().identity
    if (!identity) throw new Error('Not authenticated')

    // Remove target from local member list.
    const oldMembers = get().guildMembers[guildId] || []
    const newMembers = oldMembers.filter(m => m !== pubKey)
    if (newMembers.length === oldMembers.length) throw new Error('Target is not a member')

    // Generate new guild key.
    const newKey = generateGuildKey()
    const currentEpoch = get().guildEpochs[guildId] || 0
    const newEpoch = currentEpoch + 1

    // Generate proof against current tree.
    const myCommitment = await deriveIdentityCommitment(identity.edPrivSeed)
    let proofData: MembershipProof | null = null
    const oldTree = get().merkleTrees[guildId]
    if (oldTree) {
      try {
        proofData = await prove(oldTree, guildId, myCommitment, toBase64(identity.edPub), currentEpoch)
      } catch { /* no proof available */ }
    }

    const [commitments, allOk] = resolveCommitments(newMembers, get().commitmentsByPub)
    if (!allOk) throw new Error('Not all members have identity commitments')

    // Build new tree (without kicked member).
    const tree = await buildTree(guildId, commitments)

    // Seal new key for all remaining members using commitment-based hash.
    const sealedKeys: api.SealedKeyV2[] = []
    for (let i = 0; i < newMembers.length; i++) {
      try {
        const memberXPub = edPublicToX25519(fromBase64(newMembers[i]))
        const s = sealKey(newKey, identity.xPriv, memberXPub)
        const hash = (await leafHash(guildId, commitments[i])).toString(16)
        sealedKeys.push({
          recipient_hash: hash,
          sealed_key_b64: toBase64(s),
          sealer_pub: toBase64(identity.edPub),
          epoch: newEpoch,
        })
      } catch { /* skip invalid member */ }
    }

    // Encrypt state blob with NEW key.
    const commitmentMap: Record<string, string> = {}
    for (let i = 0; i < newMembers.length; i++) {
      commitmentMap[newMembers[i]] = commitments[i].toString(16)
    }
    const stateBlob = JSON.stringify({
      members: newMembers,
      epoch: newEpoch,
      guild_key_epoch: newEpoch,
      commitments: commitmentMap,
    })
    const encryptedBlob = encryptMessage(newKey, new TextEncoder().encode(stateBlob))

    await api.updateState(guildId, {
      new_root_hex: tree.root.toString(16),
      new_epoch: newEpoch,
      encrypted_blob_b64: toBase64(encryptedBlob),
      sealed_keys: sealedKeys,
      proof: proofData,
    })

    const newEpochs = { ...get().guildEpochs, [guildId]: newEpoch }
    set({
      merkleTrees: { ...get().merkleTrees, [guildId]: tree },
      guildMembers: { ...get().guildMembers, [guildId]: newMembers },
      guildEpochs: newEpochs,
      guildKeys: { ...get().guildKeys, [guildId]: newKey },
      guildKeysByEpoch: {
        ...get().guildKeysByEpoch,
        [guildId]: { ...get().guildKeysByEpoch[guildId], [newEpoch]: newKey },
      },
      commitmentsByPub: { ...get().commitmentsByPub, ...commitmentMap },
    })
    updateGuildsBlob(newEpochs)
  },

  syncGuildKey: async (guildId: string) => {
    const identity = useAuthStore.getState().identity
    if (!identity) return

    // Fetch keys using commitment-based recipient hash.
    if (!get().guildKeys[guildId]) {
      try {
        const myCommitment = await deriveIdentityCommitment(identity.edPrivSeed)
        const hash = (await leafHash(guildId, myCommitment)).toString(16)
        const { keys } = await api.getKeysV2(guildId, hash)
        for (const k of keys || []) {
          if (!k.sealer_pub) continue
          try {
            const sealerXPub = edPublicToX25519(fromBase64(k.sealer_pub))
            const sealedBytes = fromBase64(k.sealed_key_b64)
            const gk = unsealKey(sealedBytes, identity.xPriv, sealerXPub)
            set({
              guildKeysByEpoch: {
                ...get().guildKeysByEpoch,
                [guildId]: { ...get().guildKeysByEpoch[guildId], [k.epoch]: gk },
              },
            })
            if (k.epoch >= (get().guildEpochs[guildId] || 0)) {
              set({
                guildKeys: { ...get().guildKeys, [guildId]: gk },
                guildEpochs: { ...get().guildEpochs, [guildId]: k.epoch },
              })
            }
          } catch { /* skip invalid key */ }
        }
      } catch { /* keys not available yet */ return }
    }

    const guildKey = get().guildKeys[guildId]
    if (!guildKey) return

    // Fetch and decrypt state blob to get member list and commitments.
    try {
      const state = await api.getState(guildId)
      const encryptedBlob = fromBase64(state.encrypted_blob_b64)

      let plaintext: Uint8Array | null = null
      try {
        plaintext = decryptMessage(guildKey, encryptedBlob)
      } catch {
        const epochKeys = get().guildKeysByEpoch[guildId] || {}
        for (const key of Object.values(epochKeys)) {
          try {
            plaintext = decryptMessage(key, encryptedBlob)
            break
          } catch { /* try next */ }
        }
      }
      if (!plaintext) return

      const blob = JSON.parse(new TextDecoder().decode(plaintext))
      if (blob.members) {
        // Populate commitment cache from blob.
        const newCommitments: Record<string, string> = { ...get().commitmentsByPub }
        if (blob.commitments) {
          for (const [pub, comm] of Object.entries(blob.commitments)) {
            if (comm) newCommitments[pub] = comm as string
          }
        }

        const [commitments, allOk] = resolveCommitments(blob.members, newCommitments)
        if (!allOk) return

        const tree = await buildTree(guildId, commitments)
        set({
          guildMembers: { ...get().guildMembers, [guildId]: blob.members },
          guildEpochs: { ...get().guildEpochs, [guildId]: state.epoch },
          merkleTrees: { ...get().merkleTrees, [guildId]: tree },
          commitmentsByPub: newCommitments,
        })

        try {
          const myCommitment = await deriveIdentityCommitment(identity.edPrivSeed)
          const proof = await prove(tree, guildId, myCommitment, toBase64(identity.edPub), state.epoch)
          const encodedProof = encodeProof(proof)
          api.setMembershipProof(encodedProof)
          wsClient.subscribe(guildId, encodedProof)
        } catch { /* no proof available */ }
      }
    } catch { /* state not available yet */ }

    const avatarUrl = useAuthStore.getState().avatarUrl
    if (avatarUrl) {
      try {
        const gk = get().guildKeys[guildId]
        if (gk) {
          const encrypted = encryptMessage(gk, new TextEncoder().encode(avatarUrl))
          await api.uploadGuildAvatar(guildId, toBase64(encrypted))
        }
      } catch { /* ignore */ }
    }

    get().loadGuildAvatars(guildId)
  },

  refreshState: async (guildId: string) => {
    const identity = useAuthStore.getState().identity
    if (!identity) return

    // Fetch latest keys to get new epoch key.
    try {
      const myCommitment = await deriveIdentityCommitment(identity.edPrivSeed)
      const hash = (await leafHash(guildId, myCommitment)).toString(16)
      const { keys } = await api.getKeysV2(guildId, hash)
      for (const k of keys || []) {
        if (!k.sealer_pub) continue
        try {
          const sealerXPub = edPublicToX25519(fromBase64(k.sealer_pub))
          const sealedBytes = fromBase64(k.sealed_key_b64)
          const gk = unsealKey(sealedBytes, identity.xPriv, sealerXPub)
          set({
            guildKeysByEpoch: {
              ...get().guildKeysByEpoch,
              [guildId]: { ...get().guildKeysByEpoch[guildId], [k.epoch]: gk },
            },
          })
          // Set current key to highest epoch.
          if (k.epoch >= (get().guildEpochs[guildId] || 0)) {
            set({
              guildKeys: { ...get().guildKeys, [guildId]: gk },
              guildEpochs: { ...get().guildEpochs, [guildId]: k.epoch },
            })
          }
        } catch { /* skip invalid key */ }
      }
    } catch { /* ignore */ }

    const guildKey = get().guildKeys[guildId]
    if (!guildKey) return

    try {
      const state = await api.getState(guildId)
      const encryptedBlob = fromBase64(state.encrypted_blob_b64)

      // Try current key first, then epoch keys.
      let plaintext: Uint8Array | null = null
      try {
        plaintext = decryptMessage(guildKey, encryptedBlob)
      } catch {
        const epochKeys = get().guildKeysByEpoch[guildId] || {}
        for (const key of Object.values(epochKeys)) {
          try {
            plaintext = decryptMessage(key, encryptedBlob)
            break
          } catch { /* try next */ }
        }
      }
      if (!plaintext) return

      const blob = JSON.parse(new TextDecoder().decode(plaintext))
      if (blob.members) {
        // Populate commitment cache from blob.
        const newCommitments: Record<string, string> = { ...get().commitmentsByPub }
        if (blob.commitments) {
          for (const [pub, comm] of Object.entries(blob.commitments)) {
            if (comm) newCommitments[pub] = comm as string
          }
        }

        const [commitments, allOk] = resolveCommitments(blob.members, newCommitments)
        if (!allOk) return

        const tree = await buildTree(guildId, commitments)
        set({
          guildMembers: { ...get().guildMembers, [guildId]: blob.members },
          guildEpochs: { ...get().guildEpochs, [guildId]: state.epoch },
          merkleTrees: { ...get().merkleTrees, [guildId]: tree },
          commitmentsByPub: newCommitments,
        })

        try {
          const myCommitment = await deriveIdentityCommitment(identity.edPrivSeed)
          const proof = await prove(tree, guildId, myCommitment, toBase64(identity.edPub), state.epoch)
          const encodedProof = encodeProof(proof)
          api.setMembershipProof(encodedProof)
          wsClient.subscribe(guildId, encodedProof)
        } catch { /* not a member anymore */ }
      }
    } catch { /* ignore */ }
  },

  loadGuildAvatars: async (guildId: string) => {
    const guildKey = get().guildKeys[guildId]
    if (!guildKey) return

    try {
      const { avatars } = await api.getGuildAvatars(guildId)
      const byMember: Record<string, string> = {}
      for (const a of avatars || []) {
        try {
          const sealed = fromBase64(a.encrypted_avatar_b64)
          const plain = decryptMessage(guildKey, sealed)
          byMember[a.member_pub] = new TextDecoder().decode(plain)
        } catch { /* skip invalid */ }
      }
      set({
        avatarUrlsByGuild: {
          ...get().avatarUrlsByGuild,
          [guildId]: { ...get().avatarUrlsByGuild[guildId], ...byMember },
        },
      })
    } catch { /* ignore */ }
  },

  getGuildKey: (guildId: string) => get().guildKeys[guildId] || null,

  getAvatarUrl: (guildId: string, memberPub: string) => {
    const byMember = get().avatarUrlsByGuild[guildId]
    return byMember?.[memberPub] ?? null
  },
}))

// Register WebSocket handler for epoch_changed events.
wsClient.on('epoch_changed', (msg: any) => {
  const guildId = msg.guild_id
  if (guildId) {
    useGuildStore.getState().refreshState(guildId)
  }
})
