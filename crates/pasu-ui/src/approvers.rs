//! Who may answer an approval.
//!
//! The access token in [`crate::access`] says who may open the UI. It is one
//! value everyone at the console shares, so it cannot say which of them
//! answered. Each approver therefore holds a token of their own, issued by the
//! operator. Presenting it yields an [`Actor`]: the operator-assigned
//! identifier the decision records carry.
//!
//! The registry keeps a SHA-256 digest of each token and never the token. A
//! registry read from a file is read again on every check, so removing an
//! entry or replacing its digest takes effect on the next answer without a
//! restart. A file that cannot be read or parsed identifies nobody.
//!
//! This establishes that the answer came from the holder of a credential the
//! operator issued. It does not establish that a particular person was at the
//! keyboard.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};

const TOKEN_BYTES: usize = 32;
const DIGEST_HEX: usize = 64;
const ID_MAX: usize = 64;

/// A verified approver. Only [`Approvers::authenticate`] makes one, so holding
/// an `Actor` means a registered token was presented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    id: String,
    digest: String,
}

impl Actor {
    /// The identifier the operator assigned. Opaque: it is recorded, never
    /// interpreted.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }
}

/// The registry could not be used.
#[derive(Debug)]
pub enum ApproversError {
    /// The file could not be read.
    Read(PathBuf, std::io::Error),
    /// The content is not a registry.
    Parse(String),
    /// An identifier is empty, too long, or has a character outside
    /// `A-Z a-z 0-9 . _ -`.
    Id(String),
    /// A digest is not 64 lowercase hexadecimal characters. Names the entry.
    Digest(String),
    /// Two entries share an identifier, or two identifiers share a token.
    Duplicate(String),
    /// The OS gave no randomness, so no token could be made.
    Random(getrandom::Error),
}

impl std::fmt::Display for ApproversError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read(path, e) => write!(f, "cannot read approvers file {}: {e}", path.display()),
            Self::Parse(e) => write!(f, "approvers file is not valid: {e}"),
            Self::Id(id) => write!(
                f,
                "approver id {id:?} must be 1 to {ID_MAX} characters of A-Z a-z 0-9 . _ -"
            ),
            Self::Digest(id) => write!(
                f,
                "approver {id:?}: token_sha256 must be {DIGEST_HEX} lowercase hexadecimal characters"
            ),
            Self::Duplicate(id) => write!(
                f,
                "approver {id:?} repeats an id or shares a token with another entry"
            ),
            Self::Random(e) => write!(f, "cannot generate an approver token: {e}"),
        }
    }
}

impl std::error::Error for ApproversError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    approvers: Vec<Entry>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    token_sha256: String,
}

#[derive(Clone)]
enum Source {
    Fixed(Vec<Entry>),
    Path(PathBuf),
}

/// The approvers the operator registered.
#[derive(Clone)]
pub struct Approvers {
    source: Source,
}

impl Default for Approvers {
    fn default() -> Self {
        Self::none()
    }
}

impl Approvers {
    /// Nobody is registered: no approval can be given.
    #[must_use]
    pub fn none() -> Self {
        Self {
            source: Source::Fixed(Vec::new()),
        }
    }

    /// A registry read once from YAML text.
    ///
    /// # Errors
    /// When the text is not a registry or an entry is invalid.
    pub fn from_yaml(text: &str) -> Result<Self, ApproversError> {
        Ok(Self {
            source: Source::Fixed(parse(text)?),
        })
    }

    /// A registry backed by a file. The file must be valid now; it is read
    /// again on every check, so later edits apply without a restart.
    ///
    /// # Errors
    /// When the file cannot be read or is not a valid registry.
    pub fn from_path(path: impl Into<PathBuf>) -> Result<Self, ApproversError> {
        let path = path.into();
        load(&path)?;
        Ok(Self {
            source: Source::Path(path),
        })
    }

    /// Whether anyone is registered right now.
    #[must_use]
    pub fn configured(&self) -> bool {
        !self.entries().is_empty()
    }

    /// The approver holding `token`, if it is registered right now.
    #[must_use]
    pub fn authenticate(&self, token: &str) -> Option<Actor> {
        let digest = digest(token);
        // Every entry is compared, so timing does not say which one matched.
        self.entries().into_iter().fold(None, |found, entry| {
            if constant_time_eq(entry.token_sha256.as_bytes(), digest.as_bytes()) {
                Some(Actor {
                    id: entry.id,
                    digest: entry.token_sha256,
                })
            } else {
                found
            }
        })
    }

    /// Whether `actor` is still registered with the token it presented. False
    /// once the entry is removed or its token replaced.
    #[must_use]
    pub fn current(&self, actor: &Actor) -> bool {
        self.entries().iter().any(|entry| {
            entry.id == actor.id
                && constant_time_eq(entry.token_sha256.as_bytes(), actor.digest.as_bytes())
        })
    }

    fn entries(&self) -> Vec<Entry> {
        match &self.source {
            Source::Fixed(entries) => entries.clone(),
            // Unreadable or invalid: nobody is identified.
            Source::Path(path) => load(path).unwrap_or_default(),
        }
    }
}

/// A new approver credential: the token to hand to the approver and the
/// registry entry that verifies it.
pub struct Credential {
    /// The token. Shown once to the operator and stored nowhere by pasu.
    pub token: String,
    /// The `id` and `token_sha256` lines to add under `approvers:`.
    pub entry: String,
}

/// Make a token for `id` from the OS random source.
///
/// # Errors
/// When `id` is not a valid identifier or the OS cannot supply randomness.
pub fn issue(id: &str) -> Result<Credential, ApproversError> {
    check_id(id)?;
    let mut bytes = [0u8; TOKEN_BYTES];
    getrandom::fill(&mut bytes).map_err(ApproversError::Random)?;
    let token = hex(&bytes);
    let entry = format!("  - id: {id}\n    token_sha256: {}\n", digest(&token));
    Ok(Credential { token, entry })
}

fn load(path: &Path) -> Result<Vec<Entry>, ApproversError> {
    let text =
        std::fs::read_to_string(path).map_err(|e| ApproversError::Read(path.to_path_buf(), e))?;
    parse(&text)
}

fn parse(text: &str) -> Result<Vec<Entry>, ApproversError> {
    let file: File =
        yaml_serde::from_str(text).map_err(|e| ApproversError::Parse(e.to_string()))?;
    for (index, entry) in file.approvers.iter().enumerate() {
        check_id(&entry.id)?;
        let hex_digest = entry.token_sha256.len() == DIGEST_HEX
            && entry
                .token_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !hex_digest {
            return Err(ApproversError::Digest(entry.id.clone()));
        }
        let repeated = file.approvers[..index]
            .iter()
            .any(|earlier| earlier.id == entry.id || earlier.token_sha256 == entry.token_sha256);
        if repeated {
            return Err(ApproversError::Duplicate(entry.id.clone()));
        }
    }
    Ok(file.approvers)
}

fn check_id(id: &str) -> Result<(), ApproversError> {
    let valid = !id.is_empty()
        && id.len() <= ID_MAX
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(ApproversError::Id(id.to_string()))
    }
}

fn digest(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry(entries: &[&Credential]) -> String {
        let body: String = entries.iter().map(|c| c.entry.as_str()).collect();
        format!("approvers:\n{body}")
    }

    #[test]
    fn a_registered_token_names_its_approver_and_no_other_value_does() {
        let alice = issue("alice").unwrap();
        let bob = issue("bob").unwrap();
        let approvers = Approvers::from_yaml(&registry(&[&alice, &bob])).unwrap();
        assert_eq!(approvers.authenticate(&alice.token).unwrap().id(), "alice");
        assert_eq!(approvers.authenticate(&bob.token).unwrap().id(), "bob");
        assert!(approvers.authenticate("").is_none());
        assert!(approvers.authenticate(&alice.token[..40]).is_none());
        // The stored digest is not a credential.
        let stored = alice.entry.rsplit(' ').next().unwrap().trim();
        assert!(approvers.authenticate(stored).is_none());
    }

    #[test]
    fn the_registry_never_holds_the_token() {
        let alice = issue("alice").unwrap();
        assert_eq!(alice.token.len(), TOKEN_BYTES * 2);
        assert!(!alice.entry.contains(&alice.token));
        assert_ne!(issue("alice").unwrap().token, alice.token);
    }

    #[test]
    fn nobody_registered_means_nobody_identified() {
        let approvers = Approvers::none();
        assert!(!approvers.configured());
        assert!(approvers.authenticate("anything").is_none());
        assert!(!Approvers::from_yaml("approvers: []").unwrap().configured());
    }

    #[test]
    fn invalid_registries_are_refused_whole() {
        let alice = issue("alice").unwrap();
        let twice = registry(&[&alice, &alice]);
        assert!(matches!(
            Approvers::from_yaml(&twice),
            Err(ApproversError::Duplicate(_))
        ));
        let short = "approvers:\n  - id: a\n    token_sha256: abc\n";
        assert!(matches!(
            Approvers::from_yaml(short),
            Err(ApproversError::Digest(_))
        ));
        let spaced = alice.entry.replace("alice", "\"al ice\"");
        assert!(matches!(
            Approvers::from_yaml(&format!("approvers:\n{spaced}")),
            Err(ApproversError::Id(_))
        ));
        let extra = format!("approvers:\n{}    name: Alice\n", alice.entry);
        assert!(matches!(
            Approvers::from_yaml(&extra),
            Err(ApproversError::Parse(_))
        ));
        assert!(issue("").is_err());
    }

    #[test]
    fn errors_do_not_repeat_a_digest() {
        let alice = issue("alice").unwrap();
        let digest = alice.entry.rsplit(' ').next().unwrap().trim().to_string();
        let error = Approvers::from_yaml(&registry(&[&alice, &alice]))
            .err()
            .unwrap();
        assert!(!error.to_string().contains(&digest));
    }

    #[test]
    fn a_file_registry_follows_removal_and_replacement() {
        let dir = std::env::temp_dir().join(format!(
            "pasu-approvers-{}-{}",
            std::process::id(),
            issue("x").unwrap().token
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("approvers.yaml");
        let alice = issue("alice").unwrap();
        std::fs::write(&path, registry(&[&alice])).unwrap();
        let approvers = Approvers::from_path(&path).unwrap();
        let actor = approvers.authenticate(&alice.token).unwrap();
        assert!(approvers.current(&actor));

        let replaced = issue("alice").unwrap();
        std::fs::write(&path, registry(&[&replaced])).unwrap();
        assert!(!approvers.current(&actor), "old token after replacement");
        assert!(approvers.authenticate(&alice.token).is_none());
        assert!(approvers.authenticate(&replaced.token).is_some());

        std::fs::write(&path, "approvers: [").unwrap();
        assert!(!approvers.configured(), "unparsable file identifies nobody");
        assert!(approvers.authenticate(&replaced.token).is_none());

        std::fs::remove_file(&path).unwrap();
        assert!(approvers.authenticate(&replaced.token).is_none());
        assert!(Approvers::from_path(&path).is_err());
        std::fs::remove_dir(&dir).unwrap();
    }
}
