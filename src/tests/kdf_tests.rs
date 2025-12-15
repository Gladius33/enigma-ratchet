use crate::{
    kdf::{kdf_chain, kdf_root},
    types::{ChainKey, RootKey},
};

#[test]
fn root_kdf_changes_when_dh_output_differs() {
    let root = RootKey::new([1u8; 32]);
    let dh_one = [2u8; 32];
    let dh_two = [3u8; 32];
    let (next_root_one, chain_one) = kdf_root(&root, &dh_one).unwrap();
    let (next_root_two, chain_two) = kdf_root(&root, &dh_two).unwrap();
    assert_ne!(next_root_one.as_bytes(), next_root_two.as_bytes());
    assert_ne!(chain_one.as_bytes(), chain_two.as_bytes());
}

#[test]
fn chain_kdf_derives_distinct_outputs() {
    let chain = ChainKey::new([4u8; 32]);
    let (next_chain, message_key) = kdf_chain(&chain).unwrap();
    assert_ne!(chain.as_bytes(), next_chain.as_bytes());
    assert_ne!(next_chain.as_bytes(), message_key.as_bytes());
}

#[test]
fn chain_kdf_is_deterministic() {
    let chain = ChainKey::new([9u8; 32]);
    let (_, mk_one) = kdf_chain(&chain).unwrap();
    let (_, mk_two) = kdf_chain(&chain).unwrap();
    assert_eq!(mk_one.as_bytes(), mk_two.as_bytes());
}
