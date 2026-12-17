//! Check a run record file against its companion file.
//!
//! The format and the comparison are `pasu-integrity`'s. This module reads
//! the two files, read-only, makes sure neither changed while it did, and
//! relates the result to an anchor.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::Context as _;
use pasu_integrity::{start, Companion, Finding, Link, Malformed, Report, DOMAIN, MEDIUM};
use pasu_journal::{Anchor, Anchoring};
use serde_json::{json, Value};

/// How often the pair is read again when it changed under the reader.
const ATTEMPTS: usize = 3;

/// The companion file of `events`: the same name with `.chain` appended.
#[must_use]
pub fn companion_path(events: &Path) -> PathBuf {
    let mut name = events.as_os_str().to_owned();
    name.push(".chain");
    PathBuf::from(name)
}

/// What one read of a pair found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub report: Report,
    /// Bytes in the record file.
    pub bytes: u64,
    /// The link of every verified row, in order.
    links: Vec<Link>,
    /// False when the files kept changing while they were read. The report
    /// then describes two files that may never have existed together.
    pub stable: bool,
}

/// Size and modification time, or None for a file that is not there.
fn stamp(path: &Path) -> std::io::Result<Option<(u64, SystemTime)>> {
    match std::fs::metadata(path) {
        Ok(meta) => Ok(Some((meta.len(), meta.modified()?))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn read(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Read `events` and its companion file and compare them.
///
/// A writer appends to the record file first and to the companion second.
/// Read between the two, the pair looks like one with a row outside the
/// chain. So the sizes and times of both files are taken before and after
/// reading, and the read is repeated when they differ. A pair that never
/// holds still is reported as unstable, not as damaged.
///
/// # Errors
/// When the record file does not exist or a file cannot be read.
pub fn check(events: &Path) -> anyhow::Result<Checked> {
    check_between(events, &mut || {})
}

/// [`check`] with a point after the files were read and before they are
/// looked at again, for tests that change them there.
#[doc(hidden)]
pub fn check_between(events: &Path, between: &mut dyn FnMut()) -> anyhow::Result<Checked> {
    let companion = companion_path(events);
    let stamps = || -> anyhow::Result<_> {
        let data = stamp(events).with_context(|| format!("read {}", events.display()))?;
        let chain = stamp(&companion).with_context(|| format!("read {}", companion.display()))?;
        Ok((data, chain))
    };
    let mut last = None;
    for _ in 0..ATTEMPTS {
        let before = stamps()?;
        let data = read(events)
            .with_context(|| format!("read {}", events.display()))?
            .with_context(|| format!("{} does not exist", events.display()))?;
        let chain = read(&companion).with_context(|| format!("read {}", companion.display()))?;
        between();
        let stable = before == stamps()?
            && before.0.is_some_and(|(len, _)| len == data.len() as u64)
            && before.1.map(|(len, _)| len) == chain.as_ref().map(|c| c.len() as u64);
        let report = pasu_integrity::verify(&data, chain.as_deref());
        let links = chain
            .as_deref()
            .and_then(|bytes| Companion::parse(bytes).ok())
            .map(|parsed| {
                parsed
                    .entries
                    .iter()
                    .take(usize::try_from(report.verified).unwrap_or(0))
                    .map(|entry| entry.link)
                    .collect()
            })
            .unwrap_or_default();
        let checked = Checked {
            report,
            bytes: data.len() as u64,
            links,
            stable,
        };
        if stable {
            return Ok(checked);
        }
        last = Some(checked);
    }
    last.context("the pair was never read")
}

impl Checked {
    /// Whether every row is chained and nothing moved while it was read.
    #[must_use]
    pub fn intact(&self) -> bool {
        self.stable && self.report.finding == Finding::Intact
    }

    /// An anchor for the last verified row. None unless the pair is intact:
    /// nothing is anchored that was not checked.
    #[must_use]
    pub fn anchor(&self) -> Option<Anchor> {
        if !self.intact() {
            return None;
        }
        let generation = self.report.generation?;
        Some(Anchor {
            medium: MEDIUM.to_string(),
            domain: DOMAIN.to_string(),
            store: generation.to_string(),
            origin_seq: 0,
            origin_link: start(&generation).to_string(),
            last_seq: i64::try_from(self.report.verified).ok()?,
            head: self.report.head?.to_string(),
            unchained: 0,
        })
    }

    /// How the pair relates to an anchor made earlier, or None when the pair
    /// did not hold still while it was read: what was read may never have
    /// existed, so nothing is said about it.
    #[must_use]
    pub fn compare(&self, anchor: &Anchor) -> Option<Anchoring> {
        self.stable.then(|| self.against(anchor))
    }

    /// An anchor is taken for this pair only in the one form [`Checked::anchor`]
    /// issues: of this medium, domain and generation, starting at row 0 with
    /// the start link, and counting no row outside the chain. A run record
    /// file has no rows outside its chain, so an anchor that counts some
    /// was not issued for one.
    fn against(&self, anchor: &Anchor) -> Anchoring {
        let Some(generation) = self.report.generation else {
            return Anchoring::OtherStore;
        };
        if anchor.medium != MEDIUM
            || anchor.domain != DOMAIN
            || anchor.store != generation.to_string()
            || anchor.origin_seq != 0
            || anchor.origin_link != start(&generation).to_string()
            || anchor.unchained != 0
        {
            return Anchoring::OtherStore;
        }
        let seq = anchor.last_seq;
        let verified = i64::try_from(self.report.verified).unwrap_or(i64::MAX);
        if seq > verified {
            // The chain itself is sound as far as it goes when the rows
            // merely stop early; otherwise it breaks before the anchor.
            return match self.report.finding {
                Finding::Intact | Finding::DataAhead { .. } => Anchoring::Ahead {
                    seq,
                    last: verified,
                },
                _ => Anchoring::NotReached { seq },
            };
        }
        let found = match usize::try_from(seq) {
            Ok(0) => Some(start(&generation)),
            Ok(n) => self.links.get(n - 1).copied(),
            Err(_) => None,
        };
        match found {
            Some(link) if link.to_string() == anchor.head => Anchoring::Matches {
                seq,
                after: u64::try_from(verified - seq).unwrap_or(0),
            },
            _ => Anchoring::Conflict { seq },
        }
    }

    /// Whether the check passes: intact, stable, and equal to the expected
    /// head when one is given.
    #[must_use]
    pub fn passes(&self, expected_head: Option<&str>) -> bool {
        self.intact()
            && expected_head.is_none_or(|want| {
                self.report
                    .head
                    .is_some_and(|head| head.to_string().eq_ignore_ascii_case(want))
            })
    }
}

fn malformed(why: Malformed) -> Value {
    match why {
        Malformed::Header => json!({"part": "header"}),
        Malformed::PartialEntry => json!({"part": "partial_entry"}),
        Malformed::Entry { seq } => json!({"part": "entry", "seq": seq}),
        Malformed::Order { seq } => json!({"part": "order", "seq": seq}),
        Malformed::Offset { seq } => json!({"part": "offset", "seq": seq}),
    }
}

/// The check as JSON. `verified` is true only for an intact, stable pair.
/// `rows` and `end` say how far the rows are verified whatever the finding.
#[must_use]
pub fn report(checked: &Checked) -> Value {
    let finding = match checked.report.finding {
        Finding::Intact => json!({"kind": "intact"}),
        Finding::Unchained => json!({"kind": "unchained"}),
        Finding::Malformed(why) => json!({"kind": "malformed", "why": malformed(why)}),
        Finding::Altered { seq } => json!({"kind": "altered", "seq": seq}),
        Finding::DataAhead { bytes, partial } => {
            json!({"kind": "data_ahead", "bytes": bytes, "partial": partial})
        }
        Finding::CompanionAhead { seq } => json!({"kind": "companion_ahead", "seq": seq}),
    };
    json!({
        "medium": MEDIUM,
        "verified": checked.intact(),
        "stable": checked.stable,
        "finding": finding,
        "generation": checked.report.generation.map(|g| g.to_string()),
        "rows": checked.report.verified,
        "end": checked.report.end,
        "bytes": checked.bytes,
        "head": checked.report.head.map(|h| h.to_string()),
    })
}

/// One line that says what the check found and what it cannot rule out.
#[must_use]
pub fn line(checked: &Checked, expected_head: Option<&str>) -> String {
    let report = &checked.report;
    let through = format!(
        "{} row(s) verify, through byte {} of {}.",
        report.verified, report.end, checked.bytes
    );
    if !checked.stable {
        return format!(
            "UNSTABLE: the files changed while they were read, {ATTEMPTS} times. Nothing is \
             confirmed. Check again when no run is writing to the file."
        );
    }
    match report.finding {
        Finding::Intact => {
            let head = report.head.map(|h| h.to_string()).unwrap_or_default();
            let anchored = match expected_head {
                Some(want) if want.eq_ignore_ascii_case(&head) => {
                    "The head matches the one supplied."
                }
                Some(_) => "The head DIFFERS from the one supplied.",
                None => {
                    "No head was supplied, so a rewrite of both files or the removal of the \
                     same rows from the end of both cannot be ruled out."
                }
            };
            format!("intact: {through} head {head}. {anchored}")
        }
        Finding::Unchained => "no companion file: the rows can be read and nothing about them \
                               can be checked."
            .to_string(),
        Finding::Malformed(_) => {
            "MALFORMED companion file: it is not one this version reads. Nothing is confirmed."
                .to_string()
        }
        Finding::Altered { seq } => {
            format!("ALTERED at row {seq}: the row is not the one its link was made for. {through}")
        }
        Finding::DataAhead { bytes, partial } => format!(
            "DATA AHEAD: {bytes} byte(s) follow the last chained row{}. A writer stopped \
             between the two files, or rows were added outside the chain. {through}",
            if partial {
                ", ending in a row that was not finished"
            } else {
                ""
            }
        ),
        Finding::CompanionAhead { seq } => format!(
            "COMPANION AHEAD from row {seq}: the companion file describes rows the record file \
             does not hold. The end of the record file was removed, or the companion was \
             written ahead. {through}"
        ),
    }
}
