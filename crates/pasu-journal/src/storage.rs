//! SQL shared by normal ingestion and offline imports.
use super::Error;
use sha2::{Digest, Sha256};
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

/// Domain separation for chain links. Changing what a link covers needs a
/// new value here and a new schema version.
const CHAIN: &[u8] = b"pasu-journal-chain-v1\0";

/// A chain link: 32 bytes of SHA-256.
pub(super) type Link = [u8; 32];

/// The link before the first record of a store.
pub(super) fn genesis(store: &[u8]) -> Link {
    let mut hash = Sha256::new();
    hash.update(CHAIN);
    hash.update(store);
    hash.finalize().into()
}

/// The link of the record at `seq`, given the link before it. The sequence
/// number is covered, so a record cannot be moved, and so is every byte of
/// the body as stored.
pub(super) fn link(previous: &Link, seq: i64, body: &str) -> Link {
    let mut hash = Sha256::new();
    hash.update(CHAIN);
    hash.update(previous);
    hash.update(seq.to_be_bytes());
    hash.update(body.as_bytes());
    hash.finalize().into()
}

/// A stored link, or None for a row written before the chain existed.
pub(super) fn blob(row: &Statement<'_>, index: usize) -> Result<Option<Link>, Error> {
    match row.column_type(index)? {
        Type::Null => Ok(None),
        Type::Binary => {
            let bytes: Vec<u8> = row.read(index)?;
            Link::try_from(bytes).map(Some).map_err(|_| Error::Schema)
        }
        _ => Err(Error::Schema),
    }
}

/// Where the chain starts: every row at or below `seq` is outside it, and
/// `link` is the link before the first row inside it.
pub(super) fn origin(db: &Connection) -> Result<(i64, Link, Vec<u8>), Error> {
    let mut query = db.prepare("SELECT origin_seq,origin_link,store FROM chain")?;
    if query.next()? != State::Row {
        return Err(Error::Schema);
    }
    let link = blob(&query, 1)?.ok_or(Error::Schema)?;
    Ok((query.read(0)?, link, query.read(2)?))
}

/// The link the next record extends.
fn head(db: &Connection) -> Result<Link, Error> {
    let mut query = db.prepare("SELECT link FROM events ORDER BY seq DESC LIMIT 1")?;
    if query.next()? == State::Row {
        if let Some(link) = blob(&query, 0)? {
            return Ok(link);
        }
    }
    Ok(origin(db)?.1)
}

pub(super) fn insert(db: &Connection, source: &str, id: &str, body: &str) -> Result<(), Error> {
    let previous = head(db)?;
    let mut query = db.prepare("INSERT INTO events(source,id,body) VALUES(?1,?2,?3)")?;
    query.bind(&[source, id, body][..])?;
    query.next()?;
    let seq = integer(db, "SELECT last_insert_rowid()")?;
    let mut chained = db.prepare("UPDATE events SET link=?1 WHERE seq=?2")?;
    chained.bind((1, &link(&previous, seq, body)[..]))?;
    chained.bind((2, seq))?;
    chained.next()?;
    Ok(())
}
