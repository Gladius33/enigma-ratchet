# Protocol Overview

`enigma-ratchet` implements a Signal-inspired Double Ratchet with explicit root, sending, and receiving chains. Each participant maintains:

- Root key `RK`
- Sending chain key `CKs` and counter `Ns`
- Receiving chain key `CKr` and counter `Nr`
- Previous sending chain length `PN`
- Local X25519 key pair `DHs`
- Remote X25519 public key `DHr`
- Bounded storage of skipped message keys indexed by `(DHr, n)`

## Initialization

Both parties share a 32-byte secret derived by an external handshake. The initiator (Alice) also learns the responder's (Bob) public key. Initialization steps:

1. Construct `RatchetState` with the shared secret and hashed application context (`ad` argument).
2. Alice sets `DHr` to Bob's public key and immediately derives the first sending chain:
   - `RK, CKs = KDF_RK(RK, DH(DHs, DHr))`
3. Bob keeps `DHr = None` until he either receives Alice's first header or the environment supplies it through `set_remote_dh`.

The responder can preload a known remote key using `set_remote_dh` to support symmetric startup patterns.

## Ratchet Step

When the decrypting party observes a header carrying a new `dh_pub`, it performs the ratchet step:

1. Set `PN = Ns` and reset `Ns = 0`, `Nr = 0`.
2. Update `DHr` to the new value and compute the receiving chain:
   - `RK, CKr = KDF_RK(RK, DH(old DHs, DHr))`
3. Generate a fresh local key pair `DHs'`, derive the next sending chain:
   - `RK, CKs = KDF_RK(RK, DH(DHs', DHr))`

Subsequent encryptions use `DHs'`, while decryptions consume keys from `CKr`.

## KDF Summary

All KDFs use HKDF-SHA256 with explicit labels:

- `KDF_RK(RK, dh)`: HKDF salt = `RK`, input = `dh`, info = `b"enigma-ratchet-rk-v1"`, producing new `RK` and a chain key.
- `KDF_CK(CK)`: HKDF input = `CK`, salt = `None`, info labels `b"enigma-ratchet-ck-v1"` (next chain key) and `b"enigma-ratchet-mk-v1"` (message key).

Message keys are zeroized immediately after use.

## Header and Packet Format

Headers contain:

- `dh_pub` (32 bytes)
- `pn` (4 bytes, big-endian)
- `n` (4 bytes, big-endian)

The binary header size is fixed at 40 bytes with canonical encoding enforced by tests.

Ciphertexts are framed as:

```
u16_be header_len || header_bytes || XChaCha20-Poly1305 nonce (24B) || ciphertext || tag
```

The header length must equal 40. The header and hashed initialization AD are concatenated with the caller-provided per-message AD to form the AEAD associated data.

## Encryption Flow

1. Ensure a sending chain exists. If this is the first message on a session where the remote key is known but unused, derive the chain lazily.
2. Produce a header with current `DHs`, `PN`, and `Ns`.
3. Run `KDF_CK` on `CKs` to obtain a message key and the next chain key.
4. Encrypt using XChaCha20-Poly1305 with random 24-byte nonce and the aggregated associated data.
5. Increment `Ns`.

## Decryption Flow

1. Parse the frame, validating the header length and nonce.
2. Check if `(dh_pub, n)` matches a cached skipped key and decrypt immediately if present.
3. If the header carries a new `dh_pub`, run the ratchet step.
4. Enforce skip limits: `n - Nr` must not exceed 2000, otherwise return `SkipLimitExceeded`.
5. Generate message keys for any skipped numbers, storing them in the bounded cache (maximum 1024 entries).
6. Derive the next message key, increment `Nr`, and decrypt with the aggregated associated data.
7. After successful decryption remove any consumed skipped key to prevent replays.

## Skipped Keys

The store is indexed by the tuple `(dh_pub, n)` and evicts the oldest entries once 1024 keys are retained. Replay detection rejects duplicate packets either by refusing to reuse cached keys or by noticing a header number lower than the current counter when no cached key exists.

## Associated Data Handling

Each state records `session_ad = SHA256(ad_init)`. The final AEAD associated data concatenates `session_ad || header_bytes || ad_message`, binding both the initialization context and the sender-supplied per-message AD to every ciphertext.
