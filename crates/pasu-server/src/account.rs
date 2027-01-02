//! People who sign in with a name and a password. All of them can do the same.

use std::collections::BTreeMap;
use std::sync::Mutex;

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::Argon2;
use serde::Serialize;
use tokio::sync::Semaphore;

use crate::event::Millis;
use crate::health::open;
use crate::store::Store;

/// The account that a new server on this computer starts with. Everybody can
/// know the password, and it is shorter than one that a person may choose.
pub const FIRST: (&str, &str) = ("admin", "admin1234");
pub const MIN_PASSWORD: usize = 12;
const MAX_PASSWORD: usize = 128;
const MAX_NAME: usize = 64;
/// Failures before a name has to wait.
const FREE_TRIES: u32 = 5;
pub const WAIT: Millis = 30 * 1000;
/// How long a failure counts.
const REMEMBERED: Millis = 15 * 60 * 1000;
const MAX_NAMES: usize = 1000;
/// Each needs 19 MiB for a moment.
const HASHED_AT_ONCE: usize = 2;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Account {
    pub number: i64,
    pub name: String,
    pub created_at: Millis,
}

/// The name as it is kept.
pub fn name(text: &str) -> Result<&str, &'static str> {
    let text = text.trim();
    // A name is a part of an address, where `.` and `..` mean something else.
    let dots = text.bytes().all(|byte| byte == b'.');
    if dots || text.chars().count() > MAX_NAME || text.chars().any(char::is_control) {
        return Err("a name needs 1 to 64 visible characters");
    }
    Ok(text)
}

pub fn check_password(password: &str) -> Result<(), &'static str> {
    if (MIN_PASSWORD..=MAX_PASSWORD).contains(&password.chars().count()) {
        Ok(())
    } else {
        Err("a password needs 12 to 128 characters")
    }
}

/// Whether an account can have this password. The first one is short.
#[must_use]
pub fn possible(password: &str) -> bool {
    password.chars().count() <= MAX_PASSWORD
}

/// Adds the [`FIRST`] account when there is none.
pub fn add_first(store: &mut Store, now: Millis) -> Result<Option<Account>, String> {
    if store.has_accounts().map_err(|error| error.to_string())? {
        return Ok(None);
    }
    let (name, password) = FIRST;
    let hash = hash(password)?;
    store
        .add_account(name, &hash, now)
        .map_err(|error| error.to_string())
}

/// Argon2id with a random salt, as text with its parameters.
pub fn hash(password: &str) -> Result<String, String> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|error| error.to_string())
}

/// Takes as long without a `hash`, so the time does not tell which names exist.
#[must_use]
pub fn verify(password: &str, hash: Option<&str>) -> bool {
    let Some(hash) = hash else {
        let _ = self::hash(password);
        return false;
    };
    PasswordHash::new(hash).is_ok_and(|hash| {
        Argon2::default()
            .verify_password(password.as_bytes(), &hash)
            .is_ok()
    })
}

/// Slows down who guesses passwords.
pub struct Gate {
    /// The failures of each name and the time of the last one.
    failures: Mutex<BTreeMap<String, (u32, Millis)>>,
    pub hashing: Semaphore,
}

impl Default for Gate {
    fn default() -> Self {
        Self {
            failures: Mutex::default(),
            hashing: Semaphore::new(HASHED_AT_ONCE),
        }
    }
}

impl Gate {
    /// Whether a password may be tried now. It counts as a failure until
    /// [`Gate::passed`], so tries at the same time all count.
    pub fn try_once(&self, name: &str, now: Millis) -> bool {
        let mut failures = open(&self.failures);
        failures.retain(|_, (_, last)| now - *last < REMEMBERED);
        let name = name.to_ascii_lowercase();
        if failures.len() >= MAX_NAMES && !failures.contains_key(&name) {
            let oldest = failures.iter().min_by_key(|(_, (_, last))| *last);
            if let Some(oldest) = oldest.map(|(name, _)| name.clone()) {
                failures.remove(&oldest);
            }
        }
        let (count, last) = failures.entry(name).or_insert((0, now));
        if *count >= FREE_TRIES && now - *last < WAIT {
            return false;
        }
        *count += 1;
        *last = now;
        true
    }

    pub fn passed(&self, name: &str) {
        open(&self.failures).remove(&name.to_ascii_lowercase());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_password_is_kept_as_a_salted_hash() {
        let password = "correct horse battery";
        let one = hash(password).unwrap();
        assert!(one.starts_with("$argon2id$"));
        assert_ne!(one, hash(password).unwrap());
        assert!(verify(password, Some(&one)));
        assert!(!verify("correct horse", Some(&one)));
        assert!(!verify(password, Some("no hash")));
        assert!(!verify(password, None));
    }

    #[test]
    fn names_and_passwords_have_limits() {
        assert_eq!(name(" 김 a "), Ok("김 a"));
        for wrong in ["", "  ", "..", "a\nb", &"a".repeat(65)] {
            assert!(name(wrong).is_err(), "{wrong:?}");
        }
        assert!(check_password(&"가".repeat(12)).is_ok());
        assert!(check_password(&"a".repeat(11)).is_err());
        assert!(check_password(&"a".repeat(129)).is_err());
    }

    #[test]
    fn a_name_waits_after_some_failures() {
        let gate = Gate::default();
        for now in 0..5 {
            assert!(gate.try_once("a", now));
        }
        assert!(!gate.try_once("A", 5));
        assert!(gate.try_once("b", 5));
        assert!(gate.try_once("a", 4 + WAIT));
        assert!(!gate.try_once("a", 5 + WAIT));
        gate.passed("a");
        assert!(gate.try_once("a", 6 + WAIT));
    }

    #[test]
    fn many_names_do_not_fill_the_memory() {
        let gate = Gate::default();
        for one in 0..=MAX_NAMES {
            assert!(gate.try_once(&one.to_string(), one.try_into().unwrap()));
        }
        assert_eq!(open(&gate.failures).len(), MAX_NAMES);
    }
}
