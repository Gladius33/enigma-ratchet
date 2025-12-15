use crate::{EnigmaRatchetError, RatchetKeyPair, RatchetState};

use super::{fresh_states, sample_shared_secret};

#[test]
fn encrypt_requires_remote_key() {
    let shared = sample_shared_secret();
    let bob_keys = RatchetKeyPair::generate();
    let mut bob = RatchetState::new_bob(shared, bob_keys, b"ctx").unwrap();
    let err = bob.encrypt(b"hello", b"ad").unwrap_err();
    assert_eq!(err, EnigmaRatchetError::InvalidState);
}

#[test]
fn remote_key_can_be_set_only_once() {
    let shared = sample_shared_secret();
    let bob_keys = RatchetKeyPair::generate();
    let mut bob = RatchetState::new_bob(shared, bob_keys, b"ctx").unwrap();
    let remote = RatchetKeyPair::generate().public();
    bob.set_remote_dh(remote).unwrap();
    let err = bob.set_remote_dh(remote).unwrap_err();
    assert_eq!(err, EnigmaRatchetError::InvalidState);
}

#[test]
fn stats_reflect_activity() {
    let (mut alice, mut bob) = fresh_states();
    let packet = alice.encrypt(b"ping", b"ad").unwrap();
    bob.decrypt(&packet, b"ad").unwrap();
    assert_eq!(alice.stats().ns, 1);
    assert_eq!(bob.stats().nr, 1);
}
