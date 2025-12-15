use hkdf::Hkdf;
use sha2::Sha256;

use crate::{
    error::{EnigmaRatchetError, Result},
    types::{ChainKey, MessageKey, RootKey, CK_INFO, MK_INFO, RK_INFO},
};

pub(crate) fn kdf_root(root_key: &RootKey, dh_output: &[u8; 32]) -> Result<(RootKey, ChainKey)> {
    let hk = Hkdf::<Sha256>::new(Some(root_key.as_bytes()), dh_output);
    let mut okm = [0u8; 64];
    hk.expand(RK_INFO, &mut okm)
        .map_err(|_| EnigmaRatchetError::CryptoError)?;
    let mut next_root = [0u8; 32];
    next_root.copy_from_slice(&okm[..32]);
    let mut chain = [0u8; 32];
    chain.copy_from_slice(&okm[32..]);
    Ok((RootKey::new(next_root), ChainKey::new(chain)))
}

pub(crate) fn kdf_chain(chain_key: &ChainKey) -> Result<(ChainKey, MessageKey)> {
    let hk = Hkdf::<Sha256>::new(None, chain_key.as_bytes());
    let mut okm = [0u8; 64];
    hk.expand(CK_INFO, &mut okm[..32])
        .map_err(|_| EnigmaRatchetError::CryptoError)?;
    hk.expand(MK_INFO, &mut okm[32..])
        .map_err(|_| EnigmaRatchetError::CryptoError)?;
    let mut next_chain = [0u8; 32];
    next_chain.copy_from_slice(&okm[..32]);
    let mut message_key = [0u8; 32];
    message_key.copy_from_slice(&okm[32..]);
    Ok((ChainKey::new(next_chain), MessageKey::new(message_key)))
}
