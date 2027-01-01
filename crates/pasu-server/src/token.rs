//! Bearer tokens, kept as digests.

use std::path::Path;

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD as URL_SAFE_NO_PAD};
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

    /// A new secret, and what is kept of it.
    pub fn random() -> Result<(String, Self), String> {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).map_err(|error| error.to_string())?;
        let secret = URL_SAFE_NO_PAD.encode(bytes);
        Self::new(&secret).map(|token| (secret, token))
    }

    /// What [`Self::digest`] gave.
    #[must_use]
    pub fn from_digest(digest: &[u8]) -> Option<Self> {
        digest.try_into().ok().map(Self)
    }

    #[must_use]
    pub fn digest(&self) -> &[u8] {
        &self.0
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
