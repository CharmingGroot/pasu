//! The connectors that were added while a server ran. Those of the
//! configuration file are not here.

use sqlite::State;

use super::{Error, Store, Transaction};
use crate::event::Millis;
use crate::incident::By;
use crate::normalize::Files;
use crate::playbook::Automatic;
use crate::token::Token;

pub(super) const TABLES: &str = "
    CREATE TABLE added_connector(
        name TEXT PRIMARY KEY,
        token BLOB NOT NULL) WITHOUT ROWID;
";

impl Store {
    /// With the digests of the tokens that their senders use.
    pub fn added_connectors(&self) -> Result<Vec<(String, Token)>, Error> {
        let mut rows = self
            .db
            .prepare("SELECT name,token FROM added_connector ORDER BY name")?;
        let mut found = Vec::new();
        while rows.next()? == State::Row {
            let name: String = rows.read(0)?;
            let token = Token::from_digest(&rows.read::<Vec<u8>, _>(1)?)
                .ok_or_else(|| Error::Damaged(format!("the token of `{name}`")))?;
            found.push((name, token));
        }
        Ok(found)
    }

    /// Stores a connector with its first bundle.
    pub fn add_connector(
        &mut self,
        (name, files): (&str, &Files),
        token: &Token,
        by: &By,
        automatic: &[Automatic],
        now: Millis,
    ) -> Result<(), Error> {
        let tx = Transaction::begin(&self.db)?;
        let mut insert = self
            .db
            .prepare("INSERT INTO added_connector(name,token) VALUES(?,?)")?;
        insert.bind((1, name))?;
        insert.bind((2, token.digest()))?;
        insert.next()?;
        self.revise(&[(name, files)], Some(by), automatic, now)?;
        tx.commit()
    }

    /// The token before no longer opens anything.
    pub fn replace_token(&mut self, name: &str, token: &Token) -> Result<(), Error> {
        let mut update = self
            .db
            .prepare("UPDATE added_connector SET token=? WHERE name=?")?;
        update.bind((1, token.digest()))?;
        update.bind((2, name))?;
        update.next()?;
        Ok(())
    }

    /// Keeps the events and the earlier bundles. A last revision without files
    /// says who removed it.
    pub fn remove_connector(
        &mut self,
        name: &str,
        by: &By,
        automatic: &[Automatic],
        now: Millis,
    ) -> Result<(), Error> {
        let tx = Transaction::begin(&self.db)?;
        let mut delete = self
            .db
            .prepare("DELETE FROM added_connector WHERE name=?")?;
        delete.bind((1, name))?;
        delete.next()?;
        self.revise(&[(name, &Files::default())], Some(by), automatic, now)?;
        tx.commit()
    }
}
