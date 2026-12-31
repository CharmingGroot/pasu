//! Bearer tokens, kept as digests.

use std::path::Path;

use sha2::{Digest, Sha256};

const MIN_LENGTH: usize = 32;

#[derive(Clone)]
pub struct Token([u8; 32]);

impl Token {
    pub fn new(secret: &str) -> Result<Self, String> {
        if secret.len() < MIN_LENGTH || !secret.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(format!(
                "a token needs at least {MIN_LENGTH} visible ASCII characters"
            ));
        }
        Ok(Self(Sha256::digest(secret).into()))
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        Self::new(text.trim_end()).map_err(|error| format!("{}: {error}", path.display()))
    }

    /// Compares digests, so the time taken tells nothing about the secret.
    #[must_use]
    pub fn matches(&self, secret: &str) -> bool {
        self.0 == <[u8; 32]>::from(Sha256::digest(secret))
    }

    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
