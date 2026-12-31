//! Accounts, and the sessions in which they are signed in.

use sqlite::{State, Statement};

use super::{Error, Store, Transaction};
use crate::account::Account;
use crate::event::Millis;
use crate::token::Token;

pub(super) const TABLES: &str = "
    CREATE TABLE account(
        number INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE COLLATE NOCASE,
        password TEXT NOT NULL,
        created_at INTEGER NOT NULL);
    CREATE TABLE session(
        digest BLOB PRIMARY KEY,
        account INTEGER NOT NULL REFERENCES account(number),
        opened_at INTEGER NOT NULL,
        used_at INTEGER NOT NULL) WITHOUT ROWID;
    CREATE INDEX session_by_account ON session(account);
";

const HOUR: Millis = 60 * 60 * 1000;
/// A session ends when it was not used for this long,
const UNUSED: Millis = 7 * 24 * HOUR;
/// and at the latest after this.
const LONGEST: Millis = 30 * 24 * HOUR;

fn account(row: &Statement<'_>) -> Result<Account, Error> {
    Ok(Account {
        number: row.read(0)?,
        name: row.read(1)?,
        created_at: row.read(2)?,
    })
}

impl Store {
    /// `None` when the name is taken.
    pub fn add_account(
        &mut self,
        name: &str,
        password: &str,
        now: Millis,
    ) -> Result<Option<Account>, Error> {
        let mut insert = self.db.prepare(
            "INSERT INTO account(name,password,created_at) VALUES(?,?,?)
             ON CONFLICT(name) DO NOTHING RETURNING number,name,created_at",
        )?;
        insert.bind((1, name))?;
        insert.bind((2, password))?;
        insert.bind((3, now))?;
        let added = match insert.next()? {
            State::Row => Some(account(&insert)?),
            State::Done => return Ok(None),
        };
        // The row is stored when the statement ends.
        insert.next()?;
        Ok(added)
    }

    pub fn has_accounts(&self) -> Result<bool, Error> {
        let found = super::integer(&self.db, "SELECT EXISTS(SELECT 1 FROM account)")?;
        Ok(found == 1)
    }

    /// An account with the hash of its password.
    pub fn account(&self, name: &str) -> Result<Option<(Account, String)>, Error> {
        let mut row = self
            .db
            .prepare("SELECT number,name,created_at,password FROM account WHERE name=?")?;
        row.bind((1, name))?;
        if row.next()? != State::Row {
            return Ok(None);
        }
        Ok(Some((account(&row)?, row.read(3)?)))
    }

    /// Replaces a password and ends the sessions, but not the one to `keep`.
    /// `false` when the password is no longer `before`.
    pub fn set_password(
        &mut self,
        number: i64,
        before: &str,
        password: &str,
        keep: Option<&Token>,
    ) -> Result<bool, Error> {
        let tx = Transaction::begin(&self.db)?;
        let mut update = self
            .db
            .prepare("UPDATE account SET password=? WHERE number=? AND password=?")?;
        update.bind((1, password))?;
        update.bind((2, number))?;
        update.bind((3, before))?;
        update.next()?;
        if self.db.change_count() == 0 {
            return Ok(false);
        }
        let mut end = self
            .db
            .prepare("DELETE FROM session WHERE account=? AND digest<>?")?;
        end.bind((1, number))?;
        end.bind((2, keep.map_or(&[][..], |token| token.digest())))?;
        end.next()?;
        tx.commit()?;
        Ok(true)
    }

    /// `false` when the password that was checked is no longer the one.
    pub fn open_session(
        &mut self,
        number: i64,
        password: &str,
        token: &Token,
        now: Millis,
    ) -> Result<bool, Error> {
        let mut old = self
            .db
            .prepare("DELETE FROM session WHERE used_at<=? OR opened_at<=?")?;
        old.bind((1, now - UNUSED))?;
        old.bind((2, now - LONGEST))?;
        old.next()?;
        let mut insert = self.db.prepare(
            "INSERT INTO session(digest,account,opened_at,used_at)
             SELECT ?,number,?,? FROM account WHERE number=? AND password=?",
        )?;
        insert.bind((1, token.digest()))?;
        insert.bind((2, now))?;
        insert.bind((3, now))?;
        insert.bind((4, number))?;
        insert.bind((5, password))?;
        insert.next()?;
        Ok(self.db.change_count() == 1)
    }

    /// Who is signed in with this token.
    pub fn session(&mut self, token: &Token, now: Millis) -> Result<Option<Account>, Error> {
        let mut row = self.db.prepare(
            "SELECT number,name,created_at,used_at FROM session
             JOIN account ON number=account WHERE digest=? AND used_at>? AND opened_at>?",
        )?;
        row.bind((1, token.digest()))?;
        row.bind((2, now - UNUSED))?;
        row.bind((3, now - LONGEST))?;
        if row.next()? != State::Row {
            return Ok(None);
        }
        let found = account(&row)?;
        // Not each request writes.
        if now - row.read::<Millis, _>(3)? >= HOUR {
            let mut used = self
                .db
                .prepare("UPDATE session SET used_at=? WHERE digest=?")?;
            used.bind((1, now))?;
            used.bind((2, token.digest()))?;
            used.next()?;
        }
        Ok(Some(found))
    }

    pub fn end_session(&mut self, token: &Token) -> Result<(), Error> {
        let mut end = self.db.prepare("DELETE FROM session WHERE digest=?")?;
        end.bind((1, token.digest()))?;
        end.next()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_ends_unused_and_after_its_longest_time() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(&dir.path().join("db")).unwrap();
        let one = store.add_account("a", "hash", 0).unwrap().unwrap();
        assert!(store.add_account("A", "other", 0).unwrap().is_none());
        let (_, token) = Token::random().unwrap();
        assert!(!store.open_session(one.number, "old", &token, 0).unwrap());
        assert!(store.open_session(one.number, "hash", &token, 0).unwrap());
        assert!(store.session(&token, UNUSED).unwrap().is_none());
        let mut now = 0;
        while now + UNUSED - 1 < LONGEST {
            now += UNUSED - 1;
            assert_eq!(store.session(&token, now).unwrap(), Some(one.clone()));
        }
        assert!(store.session(&token, LONGEST).unwrap().is_none());
    }

    #[test]
    fn a_new_password_ends_the_other_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(&dir.path().join("db")).unwrap();
        let one = store.add_account("a", "1", 0).unwrap().unwrap().number;
        let two = store.add_account("b", "1", 0).unwrap().unwrap().number;
        let mut open = |account| {
            let token = Token::random().unwrap().1;
            assert!(store.open_session(account, "1", &token, 0).unwrap());
            token
        };
        let (kept, ended, other) = (open(one), open(one), open(two));
        assert!(!store.set_password(one, "0", "2", None).unwrap());
        assert!(store.session(&ended, 1).unwrap().is_some());
        assert!(store.set_password(one, "1", "2", Some(&kept)).unwrap());
        assert!(store.session(&ended, 1).unwrap().is_none());
        assert!(store.session(&kept, 1).unwrap().is_some());
        assert!(store.set_password(one, "2", "3", None).unwrap());
        assert!(store.session(&kept, 1).unwrap().is_none());
        assert!(store.session(&other, 1).unwrap().is_some());
    }
}
