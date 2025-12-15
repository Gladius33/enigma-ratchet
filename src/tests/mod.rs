pub mod header_tests;
pub mod kdf_tests;
pub mod negative_tests;
pub mod out_of_order_tests;
pub mod ratchet_encrypt_decrypt_tests;
pub mod state_tests;

use crate::{RatchetKeyPair, RatchetState};

pub(super) fn sample_shared_secret() -> [u8; 32] {
    [7u8; 32]
}

pub(super) fn fresh_states() -> (RatchetState, RatchetState) {
    let shared = sample_shared_secret();
    let bob_keys = RatchetKeyPair::generate();
    let bob_pub = bob_keys.public();
    let alice = RatchetState::new_alice(shared, bob_pub, b"handshake").unwrap();
    let bob = RatchetState::new_bob(shared, bob_keys, b"handshake").unwrap();
    (alice, bob)
}
