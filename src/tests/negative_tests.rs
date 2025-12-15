use crate::{types::MAX_SKIP, EnigmaRatchetError, RatchetKeyPair, RatchetState};

use super::{fresh_states, sample_shared_secret};

#[test]
fn replay_detection_triggers_on_duplicate_packet() {
    let (mut alice, mut bob) = fresh_states();
    let packet = alice.encrypt(b"note", b"ad").unwrap();
    let first = bob.decrypt(&packet, b"ad").unwrap();
    assert_eq!(first, b"note");
    let err = bob.decrypt(&packet, b"ad").unwrap_err();
    assert_eq!(err, EnigmaRatchetError::ReplayDetected);
}

#[test]
fn wrong_associated_data_is_rejected() {
    let (mut alice, mut bob) = fresh_states();
    let packet = alice.encrypt(b"secure", b"ad-one").unwrap();
    let err = bob.decrypt(&packet, b"ad-two").unwrap_err();
    assert_eq!(err, EnigmaRatchetError::AeadError);
}

#[test]
fn truncated_packet_is_rejected() {
    let (mut alice, mut bob) = fresh_states();
    let mut packet = alice.encrypt(b"short", b"ad").unwrap();
    packet.truncate(10);
    let err = bob.decrypt(&packet, b"ad").unwrap_err();
    assert_eq!(err, EnigmaRatchetError::InvalidPacket);
}

#[test]
fn header_length_mismatch_is_rejected() {
    let (mut alice, mut bob) = fresh_states();
    let mut packet = alice.encrypt(b"hdr", b"ad").unwrap();
    packet[0] = 0;
    packet[1] = 10;
    let err = bob.decrypt(&packet, b"ad").unwrap_err();
    assert_eq!(err, EnigmaRatchetError::InvalidPacket);
}

#[test]
fn truncated_nonce_is_rejected() {
    let (mut alice, mut bob) = fresh_states();
    let mut packet = alice.encrypt(b"nonce-cut", b"ad").unwrap();
    let header_len = u16::from_be_bytes([packet[0], packet[1]]) as usize;
    let nonce_start = 2 + header_len;
    let nonce_len = 24;
    packet.truncate(nonce_start + nonce_len - 1);
    let err = bob.decrypt(&packet, b"ad").unwrap_err();
    assert_eq!(err, EnigmaRatchetError::InvalidPacket);
}

#[test]
fn truncated_ciphertext_is_rejected() {
    let (mut alice, mut bob) = fresh_states();
    let mut packet = alice.encrypt(b"cipher-cut", b"ad").unwrap();
    let header_len = u16::from_be_bytes([packet[0], packet[1]]) as usize;
    let nonce_start = 2 + header_len;
    let nonce_len = 24;
    let ct_start = nonce_start + nonce_len;
    packet.truncate(ct_start + 5);
    let err = bob.decrypt(&packet, b"ad").unwrap_err();
    assert_eq!(err, EnigmaRatchetError::InvalidPacket);
}

#[test]
fn corrupted_header_causes_failure() {
    let (mut alice, mut bob) = fresh_states();
    let mut packet = alice.encrypt(b"header", b"ad").unwrap();
    packet[3] ^= 0x10;
    let err = bob.decrypt(&packet, b"ad").unwrap_err();
    assert_eq!(err, EnigmaRatchetError::AeadError);
}

#[test]
fn corrupted_nonce_causes_failure() {
    let (mut alice, mut bob) = fresh_states();
    let mut packet = alice.encrypt(b"nonce", b"ad").unwrap();
    let header_len = u16::from_be_bytes([packet[0], packet[1]]) as usize;
    let nonce_index = 2 + header_len;
    packet[nonce_index] ^= 0x01;
    let err = bob.decrypt(&packet, b"ad").unwrap_err();
    assert_eq!(err, EnigmaRatchetError::AeadError);
}

#[test]
fn corrupted_ciphertext_is_detected() {
    let (mut alice, mut bob) = fresh_states();
    let mut packet = alice.encrypt(b"cipher", b"ad").unwrap();
    let last = packet.len() - 1;
    packet[last] ^= 0xFF;
    let err = bob.decrypt(&packet, b"ad").unwrap_err();
    assert_eq!(err, EnigmaRatchetError::AeadError);
}

#[test]
fn skip_limit_is_enforced() {
    let (mut alice, mut bob) = fresh_states();
    let limit = MAX_SKIP as usize + 10;
    let mut packets = Vec::new();
    for idx in 0..=limit {
        packets.push(
            alice
                .encrypt(format!("msg-{idx}").as_bytes(), b"ad")
                .unwrap(),
        );
    }
    let last = packets.len() - 1;
    let err = bob.decrypt(&packets[last], b"ad").unwrap_err();
    assert_eq!(err, EnigmaRatchetError::SkipLimitExceeded);
}

#[test]
fn mismatched_shared_secrets_fail() {
    let shared_alice = sample_shared_secret();
    let shared_bob = [9u8; 32];
    let bob_keys = RatchetKeyPair::generate();
    let bob_pub = bob_keys.public();
    let mut alice = RatchetState::new_alice(shared_alice, bob_pub, b"ad").unwrap();
    let mut bob = RatchetState::new_bob(shared_bob, bob_keys, b"ad").unwrap();
    let packet = alice.encrypt(b"payload", b"ad").unwrap();
    let err = bob.decrypt(&packet, b"ad").unwrap_err();
    assert_eq!(err, EnigmaRatchetError::AeadError);
}
