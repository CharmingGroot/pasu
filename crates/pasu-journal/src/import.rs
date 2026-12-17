//! Offline import of immutable, bounded JSONL snapshots.
use super::storage::{insert, integer, lookup, Transaction};
use super::{Error, Journal};
use pasu_events::{Verdict, MAX_BYTES};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlite::State;
use std::io::{BufRead, Read};

pub(crate) const PREFIX: &str = "legacy:";
const MAX_BATCH_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyDecision {
    pub batch: String,
    pub line: u32,
    pub verdict: Verdict,
    // Digest of the original bytes excluding LF or CRLF. Never persist payloads.
    digest: String,
}

#[derive(Debug, PartialEq, Eq, Default)]
pub struct Imported {
    pub stored: u32,
    pub duplicates: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditLine {
    layer: String,
    subject: String,
    verdict: Verdict,
    reason: serde_json::Value,
}

/// The verdict of a four-field audit line, or None when `line` is not one.
///
/// A line is one when it is a JSON object of at most [`MAX_BYTES`] with
/// exactly the fields `layer`, `subject`, `verdict` and `reason`, each
/// once: `layer` and `subject` non-blank strings, `verdict` one of `allow`,
/// `ask` and `deny`, and `reason` a string or null. `line` has no line
/// ending. Import and replay both read audit lines through this.
#[must_use]
pub fn audit_verdict(line: &[u8]) -> Option<Verdict> {
    if line.len() > MAX_BYTES {
        return None;
    }
    let raw: AuditLine = serde_json::from_slice(line).ok()?;
    let valid = !raw.layer.trim().is_empty()
        && !raw.subject.trim().is_empty()
        && (raw.reason.is_string() || raw.reason.is_null());
    valid.then_some(raw.verdict)
}

fn valid_batch(batch: &str) -> bool {
    (1..=64).contains(&batch.len())
        && batch
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

impl LegacyDecision {
    pub(crate) fn decode(body: &str, source: &str, id: &str) -> Result<Self, Error> {
        let entry: Self = serde_json::from_str(body).map_err(|_| Error::Encoding)?;
        if !valid_batch(&entry.batch)
            || source.strip_prefix(PREFIX) != Some(entry.batch.as_str())
            || entry.line == 0
            || entry.line.to_string() != id
            || entry.digest.len() != 64
            || !entry.digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::Encoding);
        }
        Ok(entry)
    }
}

impl Journal {
    /// Import a closed file off the guard path. Reuse the batch key only for
    /// exact retries. Abort on the first invalid line or retention overflow.
    pub fn import_audit(
        &mut self,
        batch: &str,
        mut input: impl BufRead,
    ) -> Result<Imported, Error> {
        if !valid_batch(batch) {
            return Err(Error::InvalidBatch);
        }
        let source = format!("{PREFIX}{batch}");
        let tx = Transaction::write(&self.db)?;
        let available = i64::from(self.limit) - integer(&self.db, "SELECT count(*) FROM events")?;
        let mut bytes = 0;
        let mut line = 0u32;
        let mut buf = Vec::new();
        let mut result = Imported::default();
        loop {
            buf.clear();
            let size = input
                .by_ref()
                .take((MAX_BYTES + 2) as u64)
                .read_until(b'\n', &mut buf)
                .map_err(Error::Read)?;
            if size == 0 {
                break;
            }
            bytes += size as u64;
            if bytes > MAX_BATCH_BYTES {
                return Err(Error::InvalidLimit);
            }
            line += 1;
            if buf.last() == Some(&b'\n') {
                buf.pop();
                if buf.last() == Some(&b'\r') {
                    buf.pop();
                }
            }
            let verdict = audit_verdict(&buf).ok_or(Error::InvalidLine(line))?;
            let record = LegacyDecision {
                batch: batch.into(),
                line,
                verdict,
                digest: format!("{:x}", Sha256::digest(&buf)),
            };
            let body = serde_json::to_string(&record).map_err(|_| Error::Encoding)?;
            let id = line.to_string();
            if let Some((_, existing)) = lookup(&self.db, &source, &id)? {
                if existing != body {
                    return Err(Error::Conflict);
                }
                result.duplicates += 1;
                continue;
            }
            if i64::from(result.stored) >= available {
                return Err(Error::InvalidLimit);
            }
            insert(&self.db, &source, &id, &body)?;
            result.stored += 1;
        }
        if line == 0 {
            return Err(Error::InvalidBatch);
        }
        let mut count = self
            .db
            .prepare("SELECT count(*) FROM events WHERE source=?1")?;
        count.bind((1, source.as_str()))?;
        if count.next()? != State::Row
            || count.read::<i64, _>(0)? != i64::from(line)
            || (result.stored > 0 && result.duplicates > 0)
        {
            return Err(Error::Conflict);
        }
        tx.commit()?;
        Ok(result)
    }
}
