//! The session that the app goes on with when it starts. The address and the
//! name are a file, the token is in the keychain of the system.

use std::path::Path;

use keyring::v1::{Entry, Error};
use serde::{Deserialize, Serialize};

use crate::server::{Problem, Server};

const FILE: &str = "server.json";
const SERVICE: &str = "io.pasu.app";

#[derive(Deserialize, Serialize)]
pub struct Saved {
    pub address: String,
    /// `None` in a file from before there were accounts.
    pub name: Option<String>,
}

/// `None` when no session was saved.
pub fn load(directory: &Path) -> Result<Option<Server>, Problem> {
    let Some(Saved {
        address,
        name: Some(name),
    }) = last(directory)
    else {
        return Ok(None);
    };
    match entry(&address)?.get_password() {
        Ok(token) => Server::new(&address, &name, &token).map(Some),
        Err(Error::NoEntry) => Ok(None),
        Err(_) => Err(Problem::Keychain),
    }
}

/// Who was signed in last, and where.
pub fn last(directory: &Path) -> Option<Saved> {
    let text = std::fs::read_to_string(directory.join(FILE)).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn store(directory: &Path, server: &Server) -> Result<(), Problem> {
    entry(server.address())?
        .set_password(server.token())
        .map_err(|_| Problem::Keychain)?;
    let saved = Saved {
        address: server.address().to_owned(),
        name: Some(server.name().to_owned()),
    };
    let text = serde_json::to_string(&saved).map_err(|_| Problem::Failed)?;
    std::fs::create_dir_all(directory)
        .and_then(|()| std::fs::write(directory.join(FILE), text))
        .map_err(|_| Problem::Failed)
}

/// Forgets the token. The address and the name stay, to be offered again.
pub fn forget(address: &str) -> Result<(), Problem> {
    match entry(address)?.delete_credential() {
        Ok(()) | Err(Error::NoEntry) => Ok(()),
        Err(_) => Err(Problem::Keychain),
    }
}

fn entry(address: &str) -> Result<Entry, Problem> {
    Entry::new(SERVICE, address).map_err(|_| Problem::Keychain)
}
