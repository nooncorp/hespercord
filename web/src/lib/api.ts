const BASE = ''

// Membership proof header that gets attached to guild requests.
let currentProofHeader: string | null = null

/** Set the base64-encoded membership proof for guild API calls. */
export function setMembershipProof(proofB64: string | null) {
  currentProofHeader = proofB64
}

async function fetchJSON<T>(path: string, opts?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...Object.fromEntries(
      Object.entries(opts?.headers || {})
    ),
  }
  // Attach membership proof if set and this is a guild endpoint.
  if (currentProofHeader && path.includes('/api/guilds/')) {
    headers['X-Membership-Proof'] = currentProofHeader
  }
  const res = await fetch(BASE + path, {
    ...opts,
    headers,
    credentials: 'include',
  })
  if (!res.ok) {
    const body = await res.json().catch(() => ({}))
    throw new Error(body.error || `HTTP ${res.status}`)
  }
  return res.json()
}

// --- Auth ---

export interface AuthMe {
  discord_id: string
  username: string
  avatar_url?: string
  is_new: boolean
  ed25519_pub?: string
  x25519_pub?: string
  encrypted_privkey?: string
  key_salt?: string
  key_iterations?: number
}

export function getMe(): Promise<AuthMe> {
  return fetchJSON('/auth/me')
}

export function signup(data: {
  ed25519_pub: string
  x25519_pub: string
  encrypted_privkey: string
  key_salt: string
  key_iterations: number
}): Promise<{ status: string }> {
  return fetchJSON('/auth/signup', {
    method: 'POST',
    body: JSON.stringify(data),
  })
}

export function logout(): Promise<void> {
  return fetchJSON('/auth/logout', { method: 'POST' })
}

// --- Users ---

export interface User {
  name: string
  pub_key: string
}

export function listUsers(): Promise<User[]> {
  return fetchJSON('/api/users')
}

// --- Guilds ---

export interface Guild {
  id: string
  name: string
  owner_pub: string
}

export function createGuild(name: string): Promise<Guild> {
  return fetchJSON('/api/guilds', {
    method: 'POST',
    body: JSON.stringify({ name }),
  })
}

export function getGuild(id: string): Promise<Guild> {
  return fetchJSON(`/api/guilds/${id}`)
}

export function uploadGuildAvatar(guildId: string, encryptedAvatarB64: string): Promise<{ status: string }> {
  return fetchJSON(`/api/guilds/${guildId}/avatars`, {
    method: 'POST',
    body: JSON.stringify({ encrypted_avatar_b64: encryptedAvatarB64 }),
  })
}

export interface GuildMemberAvatar {
  member_pub: string
  encrypted_avatar_b64: string
}

export function getGuildAvatars(guildId: string): Promise<{ avatars: GuildMemberAvatar[] }> {
  return fetchJSON(`/api/guilds/${guildId}/avatars`)
}

// --- Encrypted State (Phase 2+) ---

export interface UpdateStateRequest {
  new_root_hex: string
  new_epoch: number
  encrypted_blob_b64: string
  sealed_keys: SealedKeyV2[]
  proof: any | null
}

export interface SealedKeyV2 {
  recipient_hash: string
  sealed_key_b64: string
  sealer_pub: string
  epoch: number
}

export interface GuildStateResponse {
  guild_id: string
  epoch: number
  root_hex: string
  encrypted_blob_b64: string
}

export function updateState(
  guildId: string,
  req: UpdateStateRequest
): Promise<{ status: string; epoch: number }> {
  return fetchJSON(`/api/guilds/${guildId}/state`, {
    method: 'POST',
    body: JSON.stringify(req),
  })
}

export function getState(guildId: string): Promise<GuildStateResponse> {
  return fetchJSON(`/api/guilds/${guildId}/state`)
}

export function getKeysV2(
  guildId: string,
  recipientHash: string
): Promise<{ keys: SealedKeyV2[] }> {
  return fetchJSON(`/api/guilds/${guildId}/keys-v2?hash=${recipientHash}`)
}

// --- User Guilds Blob ---

export function putGuildsBlob(encryptedBlobB64: string): Promise<{ status: string }> {
  return fetchJSON('/api/me/guilds-blob', {
    method: 'PUT',
    body: JSON.stringify({ encrypted_blob_b64: encryptedBlobB64 }),
  })
}

export function getGuildsBlob(): Promise<{ encrypted_blob_b64: string }> {
  return fetchJSON('/api/me/guilds-blob')
}

// --- Messages ---

export interface MessageEnvelope {
  id: string
  guild_id: string
  sender_pub: string
  ciphertext_b64: string
  timestamp: string
}

export function sendMessage(
  guildId: string,
  ciphertextB64: string
): Promise<MessageEnvelope> {
  return fetchJSON(`/api/guilds/${guildId}/messages`, {
    method: 'POST',
    body: JSON.stringify({ ciphertext_b64: ciphertextB64 }),
  })
}

export function getMessages(
  guildId: string,
  after?: string
): Promise<MessageEnvelope[]> {
  let path = `/api/guilds/${guildId}/messages`
  if (after) path += `?after=${encodeURIComponent(after)}`
  return fetchJSON(path)
}

// --- DMs ---

export interface DMMessage {
  id: string
  sender_pub: string
  recipient_pub: string
  ciphertext_b64: string
  message_type: number
  timestamp: string
}

export function sendDM(
  recipientPub: string,
  ciphertextB64: string,
  messageType: number
): Promise<DMMessage> {
  const urlSafe = recipientPub.replace(/\+/g, '-').replace(/\//g, '_')
  return fetchJSON(`/api/dms/${urlSafe}/messages`, {
    method: 'POST',
    body: JSON.stringify({ ciphertext_b64: ciphertextB64, message_type: messageType }),
  })
}

export function getDMs(
  peerPub: string,
  after?: string
): Promise<DMMessage[]> {
  const urlSafe = peerPub.replace(/\+/g, '-').replace(/\//g, '_')
  let path = `/api/dms/${urlSafe}/messages`
  if (after) path += `?after=${encodeURIComponent(after)}`
  return fetchJSON(path)
}

export function listDMConversations(): Promise<string[]> {
  return fetchJSON('/api/dms')
}

// --- Signal Pre-Keys ---

export interface PreKeyBundleResponse {
  pub_key: string
  registration_id: number
  identity_key_pub: string
  signed_prekey_id: number
  signed_prekey_pub: string
  signed_prekey_sig: string
  one_time_prekey?: { prekey_id: number; prekey_pub: string }
  kyber_prekey_id?: number
  kyber_prekey_pub?: string
  kyber_prekey_sig?: string
}

export function uploadPreKeys(data: {
  pub_key: string
  registration_id: number
  identity_key_pub: string
  signed_prekey_id: number
  signed_prekey_pub: string
  signed_prekey_sig: string
  one_time_prekeys: { prekey_id: number; prekey_pub: string }[]
  kyber_prekey_id?: number
  kyber_prekey_pub?: string
  kyber_prekey_sig?: string
}): Promise<{ status: string }> {
  return fetchJSON('/api/signal/prekeys', {
    method: 'POST',
    body: JSON.stringify(data),
  })
}

export function getPreKeys(pubKey: string): Promise<PreKeyBundleResponse> {
  const urlSafe = pubKey.replace(/\+/g, '-').replace(/\//g, '_')
  return fetchJSON(`/api/signal/prekeys/${urlSafe}`)
}
