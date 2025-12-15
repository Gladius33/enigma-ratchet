use super::fresh_states;

#[test]
fn basic_encrypt_decrypt_roundtrip() {
    let (mut alice, mut bob) = fresh_states();
    let packet = alice.encrypt(b"hello world", b"aad").unwrap();
    let plaintext = bob.decrypt(&packet, b"aad").unwrap();
    assert_eq!(plaintext, b"hello world");
}

#[test]
fn sequential_messages_remain_in_order() {
    let (mut alice, mut bob) = fresh_states();
    for i in 0..10 {
        let msg = format!("msg-{i}");
        let packet = alice.encrypt(msg.as_bytes(), b"aad").unwrap();
        let plaintext = bob.decrypt(&packet, b"aad").unwrap();
        assert_eq!(plaintext, msg.as_bytes());
    }
}

#[test]
fn responders_can_encrypt_after_receipt() {
    let (mut alice, mut bob) = fresh_states();
    let packet = alice.encrypt(b"first", b"aad").unwrap();
    bob.decrypt(&packet, b"aad").unwrap();
    let response = bob.encrypt(b"reply", b"aad").unwrap();
    let decoded = alice.decrypt(&response, b"aad").unwrap();
    assert_eq!(decoded, b"reply");
}
