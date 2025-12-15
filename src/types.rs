use rand::{rngs::OsRng, RngCore};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub(crate) const RK_INFO: &[u8] = b"enigma-ratchet-rk-v1";
pub(crate) const CK_INFO: &[u8] = b"enigma-ratchet-ck-v1";
pub(crate) const MK_INFO: &[u8] = b"enigma-ratchet-mk-v1";
pub(crate) const MAX_SKIP: u32 = 2000;
pub(crate) const MAX_SKIPPED_KEYS: usize = 1024;
pub(crate) const MAX_PACKET_SIZE: usize = 4 * 1024 * 1024;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct RootKey([u8; 32]);

impl RootKey {
    pub(crate) fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ChainKey([u8; 32]);

impl ChainKey {
    pub(crate) fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct MessageKey([u8; 32]);

impl MessageKey {
    pub(crate) fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct DhPublic([u8; 32]);

impl DhPublic {
    pub(crate) fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub(crate) fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for DhPublic {
    fn from(bytes: [u8; 32]) -> Self {
        DhPublic::new(bytes)
    }
}

impl Zeroize for DhPublic {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for DhPublic {}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct DhSecret([u8; 32]);

impl DhSecret {
    fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RatchetKeyPair {
    secret: DhSecret,
    public: DhPublic,
}

impl RatchetKeyPair {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self::from_secret(seed)
    }

    pub fn from_secret(secret: [u8; 32]) -> Self {
        let static_secret = StaticSecret::from(secret);
        let public = PublicKey::from(&static_secret).to_bytes();
        Self {
            secret: DhSecret::new(secret),
            public: DhPublic::from(public),
        }
    }

    pub fn public(&self) -> [u8; 32] {
        self.public.to_bytes()
    }

    pub(crate) fn public_key(&self) -> DhPublic {
        self.public
    }

    pub(crate) fn diffie(&self, remote: &DhPublic) -> [u8; 32] {
        let static_secret = StaticSecret::from(*self.secret.as_bytes());
        let remote_key = PublicKey::from(*remote.as_bytes());
        static_secret.diffie_hellman(&remote_key).to_bytes()
    }
}
