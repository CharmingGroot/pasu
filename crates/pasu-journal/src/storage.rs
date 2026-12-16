//! SQL shared by normal ingestion and offline imports.
use super::Error;
use sqlite::{Connection, State, Statement, Type};

pub(super) struct Transaction<'a> {
    db: &'a Connection,
    active: bool,
}

impl<'a> Transaction<'a> {
    pub(super) fn write(db: &'a Connection) -> Result<Self, Error> {
        db.execute("BEGIN IMMEDIATE")?;
        Ok(Self { db, active: true })
    }

    pub(super) fn read(db: &'a Connection) -> Result<Self, Error> {
        db.execute("BEGIN")?;
        Ok(Self { db, active: true })
    }

    pub(super) fn commit(mut self) -> Result<(), Error> {
        self.db.execute("COMMIT")?;
        self.active = false;
        Ok(())
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if self.active {
            // A failed write may already have rolled back the transaction.
            let _ = self.db.execute("ROLLBACK");
        }
    }
}

pub(super) fn integer(db: &Connection, sql: &str) -> Result<i64, Error> {
    let mut query = db.prepare(sql)?;
    if query.next()? != State::Row || query.column_type(0)? != Type::Integer {
        return Err(Error::Schema);
    }
    Ok(query.read(0)?)
}

// The driver's String reader stops at NUL and replaces invalid UTF-8.
// Read the exact bytes so malformed rows cannot match a valid observation.
pub(super) fn text(row: &Statement<'_>, index: usize) -> Result<String, Error> {
    if row.column_type(index)? != Type::String {
        return Err(Error::Encoding);
    }
    String::from_utf8(row.read(index)?).map_err(|_| Error::Encoding)
}

pub(super) fn lookup(
    db: &Connection,
    source: &str,
    id: &str,
) -> Result<Option<(i64, String)>, Error> {
    let mut query = db.prepare("SELECT seq,body FROM events WHERE source=?1 AND id=?2")?;
    query.bind(&[source, id][..])?;
    if query.next()? == State::Done {
        return Ok(None);
    }
    Ok(Some((query.read(0)?, text(&query, 1)?)))
}

pub(super) fn insert(db: &Connection, source: &str, id: &str, body: &str) -> Result<(), Error> {
    let mut query = db.prepare("INSERT INTO events(source,id,body) VALUES(?1,?2,?3)")?;
    query.bind(&[source, id, body][..])?;
    query.next()?;
    Ok(())
}
