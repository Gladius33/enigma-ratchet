use crate::types::MAX_SKIPPED_KEYS;

use super::fresh_states;

#[test]
fn out_of_order_delivery_is_supported() {
    let (mut alice, mut bob) = fresh_states();
    let mut packets = Vec::new();
    for i in 0..8 {
        let msg = format!("data-{i}");
        let packet = alice.encrypt(msg.as_bytes(), b"aad").unwrap();
        packets.push((msg, packet));
    }
    let order = [0, 2, 1, 4, 3, 7, 5, 6];
    for index in order {
        let (msg, packet) = &packets[index as usize];
        let plaintext = bob.decrypt(packet, b"aad").unwrap();
        assert_eq!(plaintext, msg.as_bytes());
    }
}

#[test]
fn skipped_entries_are_evicted() {
    let (mut alice, mut bob) = fresh_states();
    let total = MAX_SKIPPED_KEYS + 20;
    let mut packets = Vec::new();
    for i in 0..=total {
        let msg = format!("item-{i}");
        packets.push(msg);
    }
    let mut envelopes = Vec::new();
    for msg in &packets {
        envelopes.push(alice.encrypt(msg.as_bytes(), b"aad").unwrap());
    }
    let last_index = envelopes.len() - 1;
    bob.decrypt(&envelopes[last_index], b"aad").unwrap();
    let earliest = bob.decrypt(&envelopes[0], b"aad");
    assert!(earliest.is_err());
}
