//! The hash chain of a run record file.
//!
//! A run record file is a sequence of rows, each one line ending in a line
//! feed. Beside it sits a companion file with one fixed-width entry per row:
//! the row's number, the offset at which it ends and a link that binds the
//! row's bytes to everything before it. This crate computes links, encodes
//! and parses the companion file, and compares the two.
//!
//! It works on bytes. Opening files, locking them and making the random
//! generation identifier are the caller's. Nothing here repairs anything: a
//! pair that does not match is described, never fixed.
//!
//! What the chain shows is that the rows are the ones the links were made
//! for, in order. Someone who can write both files can rewrite both, so on
//! its own it shows no more than that. An anchor kept elsewhere is what ties
//! a pair to an earlier state.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};

/// Names the kind of chain. A link of another kind never equals one of this
/// kind, whatever bytes it covers.
pub const DOMAIN: &str = "pasu-run-jsonl-chain-v1";
/// The medium an anchor of this chain names.
pub const MEDIUM: &str = "run-jsonl";
/// The first line of every companion file.
pub const MAGIC: &str = "pasu-run-jsonl-chain v1\n";
/// Bytes in a generation identifier.
pub const GENERATION_BYTES: usize = 16;
/// Bytes in a link.
pub const LINK_BYTES: usize = 32;
/// Longest row a link is made for, line feed included.
pub const MAX_ROW_BYTES: usize = 64 * 1024 + 1;
/// Bytes of the companion file before its first entry.
pub const HEADER_BYTES: usize = MAGIC.len() + "generation ".len() + 2 * GENERATION_BYTES + 1;
/// Decimal digits of a row number and of an offset in an entry.
pub const NUMBER_DIGITS: usize = 20;
/// Bytes of one entry.
pub const ENTRY_BYTES: usize = 2 * (NUMBER_DIGITS + 1) + 2 * LINK_BYTES + 1;

/// Identifies one pair of files from its creation on. Made from the
/// operating system's random source by the caller, once per pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Generation(pub [u8; GENERATION_BYTES]);

/// A link of the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Link(pub [u8; LINK_BYTES]);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Lowercase hexadecimal of exactly `N` bytes.
fn unhex<const N: usize>(text: &[u8]) -> Option<[u8; N]> {
    if text.len() != 2 * N {
        return None;
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for (i, pair) in text.chunks_exact(2).enumerate() {
        out[i] = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

impl std::fmt::Display for Generation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&hex(&self.0))
    }
}

impl std::fmt::Display for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&hex(&self.0))
    }
}

impl Generation {
    /// From 32 lowercase hexadecimal characters.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        unhex(text.as_bytes()).map(Self)
    }
}

impl Link {
    /// From 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        unhex(text.as_bytes()).map(Self)
    }
}

/// Why a row cannot be linked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowError {
    /// The row does not end with a line feed.
    NoLineFeed,
    /// The row holds a line feed before its end: it is more than one row.
    SeveralLines,
    /// The row is longer than [`MAX_ROW_BYTES`].
    TooLong,
    /// Row numbers start at 1.
    NoNumber,
}

impl std::fmt::Display for RowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoLineFeed => "a row must end with a line feed",
            Self::SeveralLines => "a row must be one line",
            Self::TooLong => "a row is longer than the chain accepts",
            Self::NoNumber => "row numbers start at 1",
        })
    }
}

impl std::error::Error for RowError {}

/// The link before the first row: what an empty file has as its head.
#[must_use]
pub fn start(generation: &Generation) -> Link {
    let mut hash = Sha256::new();
    hash.update(DOMAIN.as_bytes());
    hash.update([0]);
    hash.update(generation.0);
    Link(hash.finalize().into())
}

/// The link of row number `seq`, whose bytes are `row` with its line feed,
/// after `previous`.
///
/// # Errors
/// When `row` is not exactly one line within the length limit, or `seq` is 0.
pub fn link(
    generation: &Generation,
    seq: u64,
    previous: &Link,
    row: &[u8],
) -> Result<Link, RowError> {
    if seq == 0 {
        return Err(RowError::NoNumber);
    }
    if row.len() > MAX_ROW_BYTES {
        return Err(RowError::TooLong);
    }
    match row.iter().position(|b| *b == b'\n') {
        None => return Err(RowError::NoLineFeed),
        Some(at) if at + 1 != row.len() => return Err(RowError::SeveralLines),
        Some(_) => {}
    }
    let mut hash = Sha256::new();
    hash.update(DOMAIN.as_bytes());
    hash.update([0]);
    hash.update(generation.0);
    hash.update(seq.to_be_bytes());
    hash.update(previous.0);
    hash.update((row.len() as u64).to_be_bytes());
    hash.update(row);
    Ok(Link(hash.finalize().into()))
}

/// One row as the companion file records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// The row's number, from 1.
    pub seq: u64,
    /// The offset in the record file just past the row's line feed.
    pub end: u64,
    pub link: Link,
}

/// The bytes a companion file starts with.
#[must_use]
pub fn header(generation: &Generation) -> Vec<u8> {
    format!("{MAGIC}generation {generation}\n").into_bytes()
}

impl Entry {
    /// The entry's bytes in a companion file.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        format!(
            "{:0width$} {:0width$} {}\n",
            self.seq,
            self.end,
            self.link,
            width = NUMBER_DIGITS
        )
        .into_bytes()
    }

    /// From exactly [`ENTRY_BYTES`] bytes in the one accepted form.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != ENTRY_BYTES {
            return None;
        }
        let number = |text: &[u8]| -> Option<u64> {
            if !text.iter().all(u8::is_ascii_digit) {
                return None;
            }
            std::str::from_utf8(text).ok()?.parse().ok()
        };
        let (seq, rest) = bytes.split_at(NUMBER_DIGITS);
        let (end, rest) = rest.strip_prefix(b" ")?.split_at(NUMBER_DIGITS);
        let (link, rest) = rest.strip_prefix(b" ")?.split_at(2 * LINK_BYTES);
        if rest != b"\n" {
            return None;
        }
        Some(Self {
            seq: number(seq)?,
            end: number(end)?,
            link: Link(unhex(link)?),
        })
    }
}

/// Why a companion file is not one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Malformed {
    /// The first [`HEADER_BYTES`] bytes are not a header of this version.
    Header,
    /// The bytes after the header are not a whole number of entries.
    PartialEntry,
    /// Entry number `seq`, counted from 1, is not in the accepted form.
    Entry { seq: u64 },
    /// Entry number `seq` does not carry that number: entries are numbered
    /// from 1 without a gap.
    Order { seq: u64 },
    /// Entry number `seq` does not end after the one before it.
    Offset { seq: u64 },
}

/// The generation a companion file names.
///
/// # Errors
/// When `bytes` does not start with a header of this version.
pub fn parse_header(bytes: &[u8]) -> Result<Generation, Malformed> {
    let header = bytes.get(..HEADER_BYTES).ok_or(Malformed::Header)?;
    header
        .strip_prefix(MAGIC.as_bytes())
        .and_then(|rest| rest.strip_prefix(b"generation "))
        .and_then(|rest| rest.strip_suffix(b"\n"))
        .and_then(unhex)
        .map(Generation)
        .ok_or(Malformed::Header)
}

/// A companion file, parsed whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Companion {
    pub generation: Generation,
    pub entries: Vec<Entry>,
}

impl Companion {
    /// Parse a companion file. Every byte must be accounted for.
    ///
    /// # Errors
    /// When the bytes are not a companion file. Nothing is skipped.
    pub fn parse(bytes: &[u8]) -> Result<Self, Malformed> {
        let generation = parse_header(bytes)?;
        let body = &bytes[HEADER_BYTES..];
        if body.len() % ENTRY_BYTES != 0 {
            return Err(Malformed::PartialEntry);
        }
        let mut entries = Vec::with_capacity(body.len() / ENTRY_BYTES);
        let mut end = 0;
        for (index, chunk) in body.chunks_exact(ENTRY_BYTES).enumerate() {
            let seq = index as u64 + 1;
            let entry = Entry::parse(chunk).ok_or(Malformed::Entry { seq })?;
            if entry.seq != seq {
                return Err(Malformed::Order { seq });
            }
            if entry.end <= end {
                return Err(Malformed::Offset { seq });
            }
            end = entry.end;
            entries.push(entry);
        }
        Ok(Self {
            generation,
            entries,
        })
    }
}

/// How a record file and its companion file relate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finding {
    /// Every row has its entry and every link matches.
    Intact,
    /// There is no companion file and the record file has rows. They can be
    /// read. Nothing about them can be checked.
    Unchained,
    /// The companion file is not one.
    Malformed(Malformed),
    /// Row `seq` is not the row its link was made for: changed, exchanged
    /// with another, or cut differently.
    Altered { seq: u64 },
    /// The record file goes on past the last entry by `bytes`. A writer
    /// stopped between the two files, or rows were added outside the chain.
    /// `partial` says the surplus does not end with a line feed.
    DataAhead { bytes: u64, partial: bool },
    /// Entries from `seq` on describe rows the record file does not hold:
    /// its end was removed, or the companion file was written ahead.
    CompanionAhead { seq: u64 },
}

/// The result of comparing a pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    /// None when there is no companion file, or its header does not parse.
    pub generation: Option<Generation>,
    /// The last row whose link matches, 0 when none does.
    pub verified: u64,
    /// The offset in the record file through which rows are verified.
    pub end: u64,
    /// The link of row `verified`, or the start link when it is 0. None
    /// without a generation.
    pub head: Option<Link>,
    pub finding: Finding,
}

/// Compare a record file with its companion file. `companion` is None when
/// the file does not exist.
///
/// Both are compared as given. The caller reads them so that neither changes
/// between the two reads, or says that it could not.
#[must_use]
pub fn verify(data: &[u8], companion: Option<&[u8]>) -> Report {
    let unchained = Report {
        generation: None,
        verified: 0,
        end: 0,
        head: None,
        finding: Finding::Unchained,
    };
    let Some(companion) = companion else {
        // Neither file, or an empty record file alone: nothing was recorded
        // yet, which is also nothing to check.
        return unchained;
    };
    let parsed = match Companion::parse(companion) {
        Ok(parsed) => parsed,
        Err(malformed) => {
            return Report {
                generation: parse_header(companion).ok(),
                finding: Finding::Malformed(malformed),
                ..unchained
            }
        }
    };
    let generation = parsed.generation;
    let (mut head, mut end, mut verified) = (start(&generation), 0u64, 0u64);
    let mut finding = Finding::Intact;
    for entry in &parsed.entries {
        let row = usize::try_from(end)
            .ok()
            .zip(usize::try_from(entry.end).ok())
            .and_then(|(from, to)| data.get(from..to));
        let Some(row) = row else {
            finding = Finding::CompanionAhead { seq: entry.seq };
            break;
        };
        match link(&generation, entry.seq, &head, row) {
            Ok(found) if found == entry.link => {
                head = found;
                end = entry.end;
                verified = entry.seq;
            }
            _ => {
                finding = Finding::Altered { seq: entry.seq };
                break;
            }
        }
    }
    if finding == Finding::Intact && (data.len() as u64) > end {
        finding = Finding::DataAhead {
            bytes: data.len() as u64 - end,
            partial: data.last() != Some(&b'\n'),
        };
    }
    Report {
        generation: Some(generation),
        verified,
        end,
        head: Some(head),
        finding,
    }
}

/// Where a writer stands: the last row it knows to be chained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub generation: Generation,
    pub seq: u64,
    pub end: u64,
    pub head: Link,
}

impl Position {
    /// The position of a new, empty pair.
    #[must_use]
    pub fn new(generation: Generation) -> Self {
        Self {
            generation,
            seq: 0,
            end: 0,
            head: start(&generation),
        }
    }

    /// The entry for `row` appended at this position, and the position after
    /// it. Nothing is written here: the caller writes the row, then the entry.
    ///
    /// # Errors
    /// When `row` cannot be linked.
    pub fn append(&self, row: &[u8]) -> Result<(Entry, Position), RowError> {
        let seq = self.seq + 1;
        let end = self.end + row.len() as u64;
        let head = link(&self.generation, seq, &self.head, row)?;
        let entry = Entry {
            seq,
            end,
            link: head,
        };
        Ok((
            entry,
            Position {
                generation: self.generation,
                seq,
                end,
                head,
            },
        ))
    }

    /// Follow rows another writer appended since this position was taken.
    /// `rows` holds the record file from `self.end` on and `entries` the
    /// companion file from the entry after `self.seq` on. Both must have been
    /// read under the lock that excludes other writers.
    ///
    /// # Errors
    /// With the finding, when the two do not continue this position intact.
    /// The position is then unchanged and the pair must not be written to.
    pub fn follow(&self, rows: &[u8], entries: &[u8]) -> Result<Position, Finding> {
        if entries.len() % ENTRY_BYTES != 0 {
            return Err(Finding::Malformed(Malformed::PartialEntry));
        }
        let mut at = *self;
        for chunk in entries.chunks_exact(ENTRY_BYTES) {
            let seq = at.seq + 1;
            let entry = Entry::parse(chunk).ok_or(Finding::Malformed(Malformed::Entry { seq }))?;
            if entry.seq != seq {
                return Err(Finding::Malformed(Malformed::Order { seq }));
            }
            if entry.end <= at.end {
                return Err(Finding::Malformed(Malformed::Offset { seq }));
            }
            let row = usize::try_from(at.end - self.end)
                .ok()
                .zip(usize::try_from(entry.end - self.end).ok())
                .and_then(|(from, to)| rows.get(from..to))
                .ok_or(Finding::CompanionAhead { seq })?;
            match link(&at.generation, seq, &at.head, row) {
                Ok(found) if found == entry.link => {
                    at = Position {
                        generation: at.generation,
                        seq,
                        end: entry.end,
                        head: found,
                    };
                }
                _ => return Err(Finding::Altered { seq }),
            }
        }
        let read = at.end - self.end;
        if (rows.len() as u64) > read {
            return Err(Finding::DataAhead {
                bytes: rows.len() as u64 - read,
                partial: rows.last() != Some(&b'\n'),
            });
        }
        Ok(at)
    }
}
