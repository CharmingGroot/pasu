//! A point of a journal's hash chain, written down so that it can be kept
//! somewhere the journal's writer cannot reach and compared later.
//!
//! An anchor is a statement about one store at one sequence number. It is not
//! a transparency log checkpoint: a journal is a linear chain with gaps left
//! by retention, not a Merkle tree, and its sequence number is not a tree
//! size.

use std::fmt::Write as _;

/// The first line of every anchor. A reader refuses any other version.
pub const FORMAT: &str = "pasu-anchor v1";
/// What kind of store the chain belongs to.
pub const MEDIUM_JOURNAL: &str = "journal";
/// The chain domain of journal schema 2.
pub const DOMAIN_JOURNAL: &str = "pasu-journal-chain-v1";
/// The longest text [`Anchor::parse`] reads.
pub const MAX_BYTES: usize = 1024;

/// Why a text is not an anchor this version reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorError {
    /// Longer than [`MAX_BYTES`], not ending in one line feed, or holding a
    /// carriage return or a byte outside printable ASCII.
    Encoding,
    /// The first line is not [`FORMAT`].
    Version,
    /// A line is missing, repeated, unknown or out of order.
    Field(&'static str),
    /// A value is not in the form its field requires.
    Value(&'static str),
}

impl std::fmt::Display for AnchorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Encoding => f.write_str("not an anchor: wrong length or encoding"),
            Self::Version => f.write_str("not an anchor of a supported version"),
            Self::Field(name) => write!(f, "anchor field `{name}` is missing or out of place"),
            Self::Value(name) => write!(f, "anchor field `{name}` has an invalid value"),
        }
    }
}

impl std::error::Error for AnchorError {}

/// One point of one chain.
///
/// The text form is the whole anchor: a future signature covers exactly
/// those bytes. Fields appear once, in the order below, as `name value`
/// lines ending in a line feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    /// The kind of store, [`MEDIUM_JOURNAL`] for a journal.
    pub medium: String,
    /// The chain domain, which fixes what a link covers.
    pub domain: String,
    /// The store identifier: 32 lowercase hex digits. A store that is
    /// created again has another one.
    pub store: String,
    /// Where the chain started when the anchor was made. Every record at or
    /// below this sequence number was outside the chain.
    pub origin_seq: i64,
    /// The link before the first record inside the chain: 64 hex digits.
    pub origin_link: String,
    /// The last sequence number that was verified. It is a position in the
    /// store, not a count of kept records. Equal to `origin_seq` for an
    /// empty chain.
    pub last_seq: i64,
    /// The link of the record at `last_seq`: 64 hex digits. Equal to
    /// `origin_link` for an empty chain.
    pub head: String,
    /// Records that were present and outside the chain, such as rows written
    /// under schema 1.
    pub unchained: u64,
}

const FIELDS: [&str; 8] = [
    "medium",
    "domain",
    "store",
    "origin-seq",
    "origin-link",
    "last-seq",
    "head",
    "unchained",
];

fn is_hex(value: &str, digits: usize) -> bool {
    value.len() == digits
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A decimal with no sign, no leading zero and no more than 19 digits.
fn decimal(value: &str) -> Option<u64> {
    let plain = !value.is_empty()
        && value.len() <= 19
        && value.bytes().all(|b| b.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'));
    plain.then(|| value.parse().ok()).flatten()
}

fn is_name(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Anchor {
    /// The canonical text. Parsing it gives this anchor back, and no other
    /// text parses to it.
    #[must_use]
    pub fn encode(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "{FORMAT}");
        let _ = writeln!(out, "medium {}", self.medium);
        let _ = writeln!(out, "domain {}", self.domain);
        let _ = writeln!(out, "store {}", self.store);
        let _ = writeln!(out, "origin-seq {}", self.origin_seq);
        let _ = writeln!(out, "origin-link {}", self.origin_link);
        let _ = writeln!(out, "last-seq {}", self.last_seq);
        let _ = writeln!(out, "head {}", self.head);
        let _ = writeln!(out, "unchained {}", self.unchained);
        out
    }

    /// Read the canonical text and nothing else.
    ///
    /// # Errors
    /// For any text [`Anchor::encode`] would not have written.
    pub fn parse(text: &str) -> Result<Self, AnchorError> {
        if text.len() > MAX_BYTES
            || !text.ends_with('\n')
            || text.ends_with("\n\n")
            || !text
                .bytes()
                .all(|b| b == b'\n' || (0x20..0x7f).contains(&b))
        {
            return Err(AnchorError::Encoding);
        }
        let mut lines = text[..text.len() - 1].split('\n');
        if lines.next() != Some(FORMAT) {
            return Err(AnchorError::Version);
        }
        let mut values = Vec::with_capacity(FIELDS.len());
        for name in FIELDS {
            let line = lines.next().ok_or(AnchorError::Field(name))?;
            let value = line
                .strip_prefix(name)
                .and_then(|rest| rest.strip_prefix(' '))
                .ok_or(AnchorError::Field(name))?;
            values.push(value);
        }
        if lines.next().is_some() {
            return Err(AnchorError::Field("end"));
        }
        let name = |index: usize| {
            is_name(values[index])
                .then(|| values[index].to_string())
                .ok_or(AnchorError::Value(FIELDS[index]))
        };
        let hex = |index: usize, digits| {
            is_hex(values[index], digits)
                .then(|| values[index].to_string())
                .ok_or(AnchorError::Value(FIELDS[index]))
        };
        let number = |index: usize| decimal(values[index]).ok_or(AnchorError::Value(FIELDS[index]));
        let position = |index: usize| {
            number(index)
                .and_then(|n| i64::try_from(n).map_err(|_| AnchorError::Value(FIELDS[index])))
        };
        let anchor = Self {
            medium: name(0)?,
            domain: name(1)?,
            store: hex(2, 32)?,
            origin_seq: position(3)?,
            origin_link: hex(4, 64)?,
            last_seq: position(5)?,
            head: hex(6, 64)?,
            unchained: number(7)?,
        };
        if anchor.last_seq < anchor.origin_seq {
            return Err(AnchorError::Value("last-seq"));
        }
        if anchor.last_seq == anchor.origin_seq && anchor.head != anchor.origin_link {
            return Err(AnchorError::Value("head"));
        }
        Ok(anchor)
    }

    /// Whether the chain was empty when the anchor was made.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.last_seq == self.origin_seq
    }
}

/// How a store relates to an anchor that was made earlier.
///
/// Only [`Anchoring::Matches`] says the store still holds the anchored
/// point. It says nothing about records after that point: those are checked
/// against each other and against nothing outside the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Anchoring {
    /// The link at the anchored sequence number is the anchored one.
    /// `after` records follow it and are not anchored.
    Matches { seq: i64, after: u64 },
    /// The same store has a different link at the anchored sequence number:
    /// the file was rewritten.
    Conflict { seq: i64 },
    /// The anchor is past the end of the store: newer records were removed,
    /// or an older copy of the file was put back.
    Ahead { seq: i64, last: i64 },
    /// Retention removed the anchored record and everything up to `first`.
    /// Nothing connects the anchor to what is left.
    Older { seq: i64, first: i64 },
    /// The anchor belongs to another store, or to another kind of chain.
    OtherStore,
    /// The chain is broken before the anchored sequence number.
    NotReached { seq: i64 },
}
