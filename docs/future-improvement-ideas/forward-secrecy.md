# Forward Secrecy in Guild Messages

## Current design (phase 3)

Guild messages use a single static 32-byte symmetric key per epoch, encrypted
with XChaCha20-Poly1305. Integrity is provided by Ed25519 per-message
signatures and per-sender sequence numbers inside the ciphertext. There is no
per-message key ratchet.

Epoch rotation happens on kick: a new key is generated and sealed for remaining
members only. Between kicks, all messages in an epoch share one key.

This means:
- **No forward secrecy.** If the epoch key leaks, every message in that epoch
  is retroactively decryptable.
- **Full history access.** Any member with the epoch key can read all messages
  from that epoch, including messages sent before they joined. This is the
  intended Discord-like UX.

## Why this is acceptable now

The tradeoff is deliberate. Forward secrecy and "new member reads history" are
fundamentally incompatible — a ratcheted-away key can't be given to a new
member. For a Discord-style product where joining a guild means seeing what's
been discussed, the static-key model is the right default.

DMs already have full forward secrecy via the Signal Protocol (X3DH + Double
Ratchet). The weaker guild model only applies to group channels where history
access is a feature, not a bug.

## Most feasible improvement: more aggressive epoch rotation

The epoch machinery already exists. Today, epochs rotate only on kick. Rotating
more frequently — every N messages, every T hours, or on every membership
change — would bound the damage window from key compromise without any UX
change.

Combined with a configurable history-sharing policy (which epoch keys to give
new members), this becomes:
- **"New members see everything"**: share all epoch keys on invite.
- **"New members see last N days"**: share only recent epoch keys.
- **"New members see nothing before join"**: share no past keys.

This gives coarse-grained forward secrecy (per-epoch, not per-message) using
infrastructure that already exists, with no ratchet rewrite and no UX
regression for the default case.

## Further options (higher effort)

**Megolm-style per-sender ratchet**: each member maintains their own outbound
ratchet. Forward secrecy per-message. History sharing is possible but
per-sender (Alice shared her history, Bob didn't). Significant implementation
cost and more complex UX.

**Signal Sender Keys**: per-sender ratchet with full re-key on every membership
change. Strong forward secrecy, no history access for new members at all. Best
security properties but the wrong UX for a Discord-like product.

Neither of these is worth pursuing until the simpler epoch-rotation improvement
has been tried and found insufficient.
