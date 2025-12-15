use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};

use crate::{
    error::{EnigmaRatchetError, Result},
    header::{Header, HEADER_LEN},
    kdf::{kdf_chain, kdf_root},
    state::SkippedKeyStore,
    types::{
        ChainKey, DhPublic, MessageKey, RatchetKeyPair, RootKey, MAX_PACKET_SIZE, MAX_SKIP,
        MAX_SKIPPED_KEYS,
    },
};

const NONCE_LEN: usize = 24;
const MIN_TAG_LEN: usize = 16;

pub struct RatchetState {
    root_key: RootKey,
    sending_chain: Option<ChainKey>,
    receiving_chain: Option<ChainKey>,
    dh_pair: RatchetKeyPair,
    remote_public: Option<DhPublic>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: SkippedKeyStore,
    session_ad: [u8; 32],
}

pub struct RatchetStats {
    pub ns: u32,
    pub nr: u32,
    pub pn: u32,
    pub skipped: usize,
}

impl RatchetState {
    pub fn new_alice(shared_secret: [u8; 32], bob_dh_pub: [u8; 32], ad: &[u8]) -> Result<Self> {
        let mut state = Self::base_state(shared_secret, RatchetKeyPair::generate(), ad);
        state.set_remote_dh(bob_dh_pub)?;
        Ok(state)
    }

    pub fn new_bob(
        shared_secret: [u8; 32],
        bob_dh_keypair: RatchetKeyPair,
        ad: &[u8],
    ) -> Result<Self> {
        Ok(Self::base_state(shared_secret, bob_dh_keypair, ad))
    }

    pub fn set_remote_dh(&mut self, dh_pub: [u8; 32]) -> Result<()> {
        if self.remote_public.is_some() {
            return Err(EnigmaRatchetError::InvalidState);
        }
        self.remote_public = Some(DhPublic::from(dh_pub));
        self.derive_sending_chain()
    }

    pub fn export_public_dh(&self) -> [u8; 32] {
        self.dh_pair.public()
    }

    pub fn stats(&self) -> RatchetStats {
        RatchetStats {
            ns: self.ns,
            nr: self.nr,
            pn: self.pn,
            skipped: self.skipped.len(),
        }
    }

    pub fn encrypt(&mut self, plaintext: &[u8], ad: &[u8]) -> Result<Vec<u8>> {
        if self.remote_public.is_none() {
            return Err(EnigmaRatchetError::InvalidState);
        }
        if self.sending_chain.is_none() {
            self.derive_sending_chain()?;
        }
        let header = Header::new(self.dh_pair.public_key(), self.pn, self.ns);
        let header_bytes = header.encode();
        let message_key = self.next_sending_message_key()?;
        let associated = self.associated_data(&header_bytes, ad);
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let cipher = XChaCha20Poly1305::new_from_slice(message_key.as_bytes())
            .map_err(|_| EnigmaRatchetError::CryptoError)?;
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &associated,
                },
            )
            .map_err(|_| EnigmaRatchetError::AeadError)?;
        let header_len = header_bytes.len();
        if header_len != HEADER_LEN {
            return Err(EnigmaRatchetError::InvalidPacket);
        }
        let mut packet = Vec::with_capacity(2 + header_len + NONCE_LEN + ciphertext.len());
        packet.extend_from_slice(&(header_len as u16).to_be_bytes());
        packet.extend_from_slice(&header_bytes);
        packet.extend_from_slice(&nonce);
        packet.extend_from_slice(&ciphertext);
        self.ns = self
            .ns
            .checked_add(1)
            .ok_or(EnigmaRatchetError::InvalidState)?;
        Ok(packet)
    }

    pub fn decrypt(&mut self, packet: &[u8], ad: &[u8]) -> Result<Vec<u8>> {
        let (header, header_bytes, nonce, ciphertext) = Self::parse_packet(packet)?;
        if let Some(key) = self.skipped.take(header.dh_pub, header.n) {
            return self.decrypt_with_key(key, &nonce, ciphertext, &header_bytes, ad);
        }
        self.prepare_receiving_chain(&header)?;
        let message_key = self.receive_message_key()?;
        self.decrypt_with_key(message_key, &nonce, ciphertext, &header_bytes, ad)
    }

    fn base_state(shared_secret: [u8; 32], dh_pair: RatchetKeyPair, ad: &[u8]) -> RatchetState {
        RatchetState {
            root_key: RootKey::new(shared_secret),
            sending_chain: None,
            receiving_chain: None,
            dh_pair,
            remote_public: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: SkippedKeyStore::new(MAX_SKIPPED_KEYS),
            session_ad: hash_ad(ad),
        }
    }

    fn derive_sending_chain(&mut self) -> Result<()> {
        let remote = self.remote_public.ok_or(EnigmaRatchetError::InvalidState)?;
        let dh = self.dh_pair.diffie(&remote);
        let (next_root, chain) = kdf_root(&self.root_key, &dh)?;
        self.root_key = next_root;
        self.sending_chain = Some(chain);
        Ok(())
    }

    fn next_sending_message_key(&mut self) -> Result<MessageKey> {
        let current = self
            .sending_chain
            .take()
            .ok_or(EnigmaRatchetError::InvalidState)?;
        let (next, mk) = kdf_chain(&current)?;
        self.sending_chain = Some(next);
        Ok(mk)
    }

    fn prepare_receiving_chain(&mut self, header: &Header) -> Result<()> {
        if self.remote_public != Some(header.dh_pub) {
            self.skip_message_keys(header.pn)?;
            self.dh_ratchet(header.dh_pub)?;
        }
        if header.n < self.nr {
            return Err(EnigmaRatchetError::ReplayDetected);
        }
        if header.n > self.nr {
            let diff = header
                .n
                .checked_sub(self.nr)
                .ok_or(EnigmaRatchetError::InvalidState)?;
            if diff > MAX_SKIP {
                return Err(EnigmaRatchetError::SkipLimitExceeded);
            }
            self.skip_message_keys(header.n)?;
        }
        Ok(())
    }

    fn skip_message_keys(&mut self, target: u32) -> Result<()> {
        let remote = match self.remote_public {
            Some(r) => r,
            None => return Ok(()),
        };
        while self.nr < target {
            let key = self.next_receiving_key()?;
            self.skipped.insert(remote, self.nr, key);
            self.nr = self
                .nr
                .checked_add(1)
                .ok_or(EnigmaRatchetError::InvalidState)?;
        }
        Ok(())
    }

    fn receive_message_key(&mut self) -> Result<MessageKey> {
        let key = self.next_receiving_key()?;
        self.nr = self
            .nr
            .checked_add(1)
            .ok_or(EnigmaRatchetError::InvalidState)?;
        Ok(key)
    }

    fn next_receiving_key(&mut self) -> Result<MessageKey> {
        let current = self
            .receiving_chain
            .take()
            .ok_or(EnigmaRatchetError::InvalidState)?;
        let (next, mk) = kdf_chain(&current)?;
        self.receiving_chain = Some(next);
        Ok(mk)
    }

    fn decrypt_with_key(
        &self,
        message_key: MessageKey,
        nonce: &[u8; NONCE_LEN],
        ciphertext: &[u8],
        header_bytes: &[u8],
        ad: &[u8],
    ) -> Result<Vec<u8>> {
        let associated = self.associated_data(header_bytes, ad);
        let cipher = XChaCha20Poly1305::new_from_slice(message_key.as_bytes())
            .map_err(|_| EnigmaRatchetError::CryptoError)?;
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &associated,
                },
            )
            .map_err(|_| EnigmaRatchetError::AeadError)
    }

    fn associated_data(&self, header: &[u8], extra: &[u8]) -> Vec<u8> {
        let mut data = Vec::with_capacity(self.session_ad.len() + header.len() + extra.len());
        data.extend_from_slice(&self.session_ad);
        data.extend_from_slice(header);
        data.extend_from_slice(extra);
        data
    }

    fn parse_packet(packet: &[u8]) -> Result<(Header, Vec<u8>, [u8; NONCE_LEN], &[u8])> {
        if packet.len() < 2 || packet.len() > MAX_PACKET_SIZE {
            return Err(EnigmaRatchetError::InvalidPacket);
        }
        let header_len = u16::from_be_bytes([packet[0], packet[1]]) as usize;
        if header_len != HEADER_LEN {
            return Err(EnigmaRatchetError::InvalidPacket);
        }
        let min_len = 2 + header_len + NONCE_LEN + MIN_TAG_LEN;
        if packet.len() < min_len {
            return Err(EnigmaRatchetError::InvalidPacket);
        }
        let header_start = 2;
        let header_end = header_start + header_len;
        let header_slice = &packet[header_start..header_end];
        let (header, consumed) = Header::decode(header_slice)?;
        if consumed != HEADER_LEN {
            return Err(EnigmaRatchetError::InvalidHeader);
        }
        let header_bytes = header_slice.to_vec();
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&packet[header_end..header_end + NONCE_LEN]);
        let ciphertext = &packet[header_end + NONCE_LEN..];
        Ok((header, header_bytes, nonce, ciphertext))
    }

    fn dh_ratchet(&mut self, new_remote: DhPublic) -> Result<()> {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.remote_public = Some(new_remote);
        let dh_recv = self.dh_pair.diffie(&new_remote);
        let (root_after_recv, recv_chain) = kdf_root(&self.root_key, &dh_recv)?;
        self.root_key = root_after_recv;
        self.receiving_chain = Some(recv_chain);
        self.dh_pair = RatchetKeyPair::generate();
        let remote = self.remote_public.ok_or(EnigmaRatchetError::InvalidState)?;
        let dh_send = self.dh_pair.diffie(&remote);
        let (root_after_send, send_chain) = kdf_root(&self.root_key, &dh_send)?;
        self.root_key = root_after_send;
        self.sending_chain = Some(send_chain);
        Ok(())
    }
}

fn hash_ad(ad: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ad);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}
