# API Reference

## Types

- `RatchetKeyPair`: public helper wrapping an X25519 secret/public pair.
  - `RatchetKeyPair::generate() -> Self` uses `OsRng`.
  - `RatchetKeyPair::from_secret([u8; 32]) -> Self` builds from deterministic material.
  - `public(&self) -> [u8; 32]` returns the X25519 public key.
- `RatchetState`: main state machine. Construct through `new_alice` or `new_bob`.
- `RatchetStats`: read-only counters with `ns`, `nr`, `pn`, and total skipped entries.
- `EnigmaRatchetError`: error enum covering `InvalidPacket`, `InvalidHeader`, `AeadError`, `SkipLimitExceeded`, `ReplayDetected`, `InvalidState`, and `CryptoError`.

All constructors and methods return `Result<_, EnigmaRatchetError>` unless noted otherwise.

## Constructors

```rust
RatchetState::new_alice(shared: [u8; 32], bob_pub: [u8; 32], ad: &[u8]) -> Result<RatchetState, EnigmaRatchetError>
```

Creates an initiator state. A fresh local key pair is generated internally. `ad` is hashed (SHA-256) once and mixed into all associated data calculations.

```rust
RatchetState::new_bob(shared: [u8; 32], bob_keys: RatchetKeyPair, ad: &[u8]) -> Result<RatchetState, EnigmaRatchetError>
```

Creates a responder using an externally managed X25519 key pair. Bob may immediately call `set_remote_dh` if the handshake already provided an initiator public key.

## Session Methods

- `set_remote_dh(&mut self, remote: [u8; 32])`: Allowed only once before any ratchet step. Primarily for responders wishing to send before receiving the first packet. Errors with `InvalidState` if invoked twice or before initialization is complete.
- `export_public_dh(&self) -> [u8; 32]`: Returns the current sending public key.
- `stats(&self) -> RatchetStats`: Useful for telemetry or monitoring.
- `encrypt(&mut self, plaintext: &[u8], ad: &[u8]) -> Result<Vec<u8>, EnigmaRatchetError>`: Encrypts and frames a packet. The associated data slice is concatenated after the initialization hash and header, so it must match on decrypt.
- `decrypt(&mut self, packet: &[u8], ad: &[u8]) -> Result<Vec<u8>, EnigmaRatchetError>`: Parses, validates, and decrypts a packet. The caller must pass the exact same `ad` slice that was used for encryption.

## Error Semantics

- `InvalidPacket`: framing failure (wrong header length, truncated data).
- `InvalidHeader`: header decoding failed because the length was not 40 bytes.
- `AeadError`: AEAD authentication failed (wrong AD, tampering, wrong shared secret).
- `SkipLimitExceeded`: received message number advanced by more than 2000 positions.
- `ReplayDetected`: packet reused the same `(dh_pub, n)` combination.
- `InvalidState`: method used before initialization completed (e.g., encrypting without a remote key) or counter overflow.
- `CryptoError`: HKDF or key-related failures (not expected during normal operation).

## Serialization Helpers

All serialization is internal and deterministic. Consumers do not need to manipulate headers directly, but the framing format (`u16 || header || nonce || ciphertext+tag`) is fixed for interoperability testing. `cargo test` includes dedicated cases for header and packet round-trips.
