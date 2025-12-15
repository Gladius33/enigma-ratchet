use crate::{
    error::EnigmaRatchetError,
    header::{Header, HEADER_LEN},
    types::DhPublic,
};

use super::fresh_states;

#[test]
fn header_roundtrip() {
    let header = Header::new(DhPublic::from([5u8; 32]), 10, 55);
    let encoded = header.encode();
    assert_eq!(encoded.len(), HEADER_LEN);
    let (decoded, consumed) = Header::decode(&encoded).unwrap();
    assert_eq!(consumed, HEADER_LEN);
    assert_eq!(decoded.dh_pub.to_bytes(), [5u8; 32]);
    assert_eq!(decoded.pn, 10);
    assert_eq!(decoded.n, 55);
}

#[test]
fn header_decode_rejects_truncated() {
    let mut bytes = Header::new(DhPublic::from([6u8; 32]), 1, 2).encode();
    bytes.pop();
    let err = Header::decode(&bytes).unwrap_err();
    assert_eq!(err, EnigmaRatchetError::InvalidHeader);
}

#[test]
fn packet_framing_roundtrip() {
    let (mut alice, _) = fresh_states();
    let packet = alice.encrypt(b"frame", b"aad").unwrap();
    let header_len = u16::from_be_bytes([packet[0], packet[1]]) as usize;
    assert_eq!(header_len, HEADER_LEN);
    let (header, consumed) = Header::decode(&packet[2..]).unwrap();
    assert_eq!(consumed, HEADER_LEN);
    assert_eq!(header.n, 0);
}
