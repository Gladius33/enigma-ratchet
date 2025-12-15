#![forbid(unsafe_code)]

mod error;
mod header;
mod kdf;
mod ratchet;
mod state;
mod types;

pub use crate::error::{EnigmaRatchetError, Result};
pub use crate::ratchet::{RatchetState, RatchetStats};
pub use crate::types::RatchetKeyPair;

#[cfg(test)]
mod tests;
