use crate::{
    error::{EnigmaRatchetError, Result},
    types::DhPublic,
};

pub const HEADER_LEN: usize = 40;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) dh_pub: DhPublic,
    pub(crate) pn: u32,
    pub(crate) n: u32,
}

impl Header {
    pub(crate) fn new(dh_pub: DhPublic, pn: u32, n: u32) -> Self {
        Self { dh_pub, pn, n }
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN);
        out.extend_from_slice(self.dh_pub.as_bytes());
        out.extend_from_slice(&self.pn.to_be_bytes());
        out.extend_from_slice(&self.n.to_be_bytes());
        out
    }

    pub(crate) fn decode(input: &[u8]) -> Result<(Self, usize)> {
        if input.len() < HEADER_LEN {
            return Err(EnigmaRatchetError::InvalidHeader);
        }
        let mut dh_bytes = [0u8; 32];
        dh_bytes.copy_from_slice(&input[..32]);
        let dh_pub = DhPublic::from(dh_bytes);
        let pn = u32::from_be_bytes([input[32], input[33], input[34], input[35]]);
        let n = u32::from_be_bytes([input[36], input[37], input[38], input[39]]);
        Ok((Self { dh_pub, pn, n }, HEADER_LEN))
    }
}
