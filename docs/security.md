# Security Notes

## Threat Model

The crate targets asynchronous messaging systems where adversaries can observe, drop, replay, and reorder packets. Compromise of a single message key should not leak past traffic or future secrecy after a single DH ratchet, provided the attacker does not control both parties simultaneously.

## Core Properties

- **Forward secrecy**: every DH ratchet mixes a fresh X25519 key pair with the remote public key, deriving new root and chain keys via HKDF. Once a message key is derived and consumed it is forgotten, preventing recovery after compromise.
- **Post-compromise security**: once a compromised party performs a DH ratchet with an uncompromised peer, subsequent roots and chains are independent of old material.
- **Integrity**: XChaCha20-Poly1305 provides ciphertext authentication over the payload, nonce, canonical header bytes, and application supplied associated data.
- **Zeroization**: root keys, chain keys, DH secrets, and message keys derive from `Zeroize` types and are wiped on drop. Stored skipped keys are also zeroized when evicted.
- **Replay resistance**: `(dh_pub, n)` tuples are single-use. Cached skipped keys are removed on consumption, and any packet with a stale message number results in `ReplayDetected`.

## Limits and Safe Usage

- Maximum queued skipped keys: 1024. Messages skipped beyond this bound may not be decryptable later.
- Maximum difference between received message numbers in the current chain: 2000. Exceeding this gap produces `SkipLimitExceeded`.
- `new_bob` does not set the remote DH key automatically. Either wait for the first inbound packet or call `set_remote_dh` once before encrypting.
- The crate assumes the shared secret handed to `new_alice`/`new_bob` already authenticates the counterpart (e.g., via X3DH). No peer authentication is performed internally.
- Always provide meaningful associated data so that ciphertexts bind to the surrounding channel context (session identifiers, transcript hashes, etc.).
- Nonce generation relies on `OsRng`. Ensure the operating system provides secure randomness wherever the crate runs.

## Residual Risks

- Denial-of-service remains possible through repeated malformed packets; the parser performs constant checks, but the caller should still enforce application-level rate limits.
- Application code must persist `RatchetState` securely between calls; otherwise state loss causes message loss since message keys are never derivable twice.
- The crate does not implement a storage backend for skipped keys. If more than 1024 messages remain out of order the oldest are evicted, and decrypting them later is impossible.
