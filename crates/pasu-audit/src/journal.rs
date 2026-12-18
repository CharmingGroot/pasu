//! [`JournalSink`] — hand each decision to a `pasu-journal` database.
//!
//! The JSONL line has no time and no identity, so a decision read back from a
//! log file cannot be placed among other observations. This sink stamps both
//! when the guard decides and stores a `pasu-events` record.
//!
//! The record carries the verdict, the time, the tool name or destination and
//! the SHA-256 of the JSONL line this crate writes for the same decision. It
//! does not carry the reason, which may quote policy text. Use the digest to
//! find the line in a JSONL sink.
//!
//! **Storage is not on the guard's critical path.** `record` never waits for
//! the database. A full queue or a failed write loses the record, never the
//! verdict, and the next record that is accepted is preceded by a gap record
//! that says how many were lost. A gap record is a stored row that stands for
//! lost ones: [`Stats::gaps`] counts them apart from the decisions.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use pasu_core::{AuditContext, AuditRecord, AuditSink, VerdictKind};
use pasu_events::{
    Approval, Clock, Event, Kind, Quality, Reference, Refusal, ResponseKind, Target, Time, Verdict,
    APPROVAL_VERSION, TOOL_CALL, VERSION,
};
pub use pasu_journal::Stats;
use pasu_journal::{Journal, Submit, Worker};
use sha2::{Digest, Sha256};

/// Records waiting for the writer thread. More than this many decisions
/// arriving faster than the disk accepts them are counted as lost.
const QUEUE: usize = 1024;
/// `SystemTime` is read in nanoseconds, but nothing promises that resolution.
const PRECISION_NS: u64 = 1_000;

/// The journal could not be opened or its writer could not start.
#[derive(Debug)]
pub struct JournalError(pasu_journal::Error);

impl std::fmt::Display for JournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cannot use the journal: {}", self.0)
    }
}

impl std::error::Error for JournalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Open a journal and add it to the sinks a guard already writes to.
///
/// Returns the combined sink for the guard and the journal itself, which the
/// caller keeps to [`JournalSink::finish`] on shutdown.
///
/// # Errors
/// See [`JournalSink::open`].
pub fn add_journal(
    existing: Option<Arc<dyn AuditSink>>,
    path: impl AsRef<Path>,
    limit: u32,
    source: &str,
) -> Result<(Arc<dyn AuditSink>, Arc<JournalSink>), JournalError> {
    let journal = Arc::new(JournalSink::open(path, limit, source)?);
    let mut sinks: Vec<Arc<dyn AuditSink>> = existing.into_iter().collect();
    sinks.push(journal.clone());
    Ok((Arc::new(crate::Tee(sinks)), journal))
}

/// Stores decisions in a journal on a background thread.
pub struct JournalSink {
    worker: Mutex<Option<Worker>>,
    source: String,
    session: u64,
    next: AtomicU64,
    reported: AtomicU64,
}

impl JournalSink {
    /// Open the database at `path`, keeping at most `limit` records.
    ///
    /// `source` names this guard process among the writers of the journal's
    /// readers, for example `pasu-proxy`. One database takes one writer.
    ///
    /// # Errors
    /// When the path cannot be opened as a journal. Fail at startup: a guard
    /// that was asked to keep a journal and silently keeps none misleads its
    /// operator.
    pub fn open(path: impl AsRef<Path>, limit: u32, source: &str) -> Result<Self, JournalError> {
        let worker = Journal::open(path, limit)
            .and_then(|journal| journal.worker(QUEUE))
            .map_err(JournalError)?;
        Ok(Self {
            worker: Mutex::new(Some(worker)),
            source: source.to_string(),
            session: now_ns(),
            next: AtomicU64::new(0),
            reported: AtomicU64::new(0),
        })
    }

    /// What the writer has done so far. `None` after [`JournalSink::finish`].
    pub fn stats(&self) -> Option<Stats> {
        self.worker.lock().ok()?.as_ref().map(Worker::stats)
    }

    /// Write what is queued and stop. Call once on shutdown, off the guard
    /// path. Decisions recorded afterwards are not stored.
    pub fn finish(&self) -> Option<Stats> {
        let worker = self.worker.lock().ok()?.take()?;
        worker.finish().ok().map(|(_, stats)| stats)
    }

    fn event(
        &self,
        kind: Kind,
        quality: Quality,
        verdict: Option<Verdict>,
        evidence: String,
    ) -> Event {
        let now = Time {
            clock: Clock::Unix,
            ns: now_ns(),
            precision_ns: PRECISION_NS,
        };
        Event {
            version: VERSION,
            source: self.source.clone(),
            // Unique across restarts without reading the database back.
            id: format!(
                "{}-{}",
                self.session,
                self.next.fetch_add(1, Ordering::Relaxed)
            ),
            evidence,
            occurred: now,
            collected: now,
            quality,
            kind,
            scope: None,
            process: None,
            claimed_run: None,
            verdict,
            parent: None,
            target: None,
            cause: None,
            approval: None,
            evidence_quality: None,
            view: None,
            authorization: None,
            revokes: None,
        }
    }
}

impl AuditSink for JournalSink {
    fn record(&self, record: &AuditRecord) {
        self.record_with(record, &AuditContext::default());
    }

    fn record_with(&self, record: &AuditRecord, context: &AuditContext) {
        let Ok(line) = serde_json::to_string(record) else {
            return;
        };
        let verdict = match record.verdict {
            VerdictKind::Allow => Verdict::Allow,
            VerdictKind::Deny => Verdict::Deny,
            VerdictKind::Ask => Verdict::Ask,
        };
        let evidence = format!("sha256:{:x}", Sha256::digest(line.as_bytes()));
        let mut decision = self.event(Kind::Decision, Quality::Observed, Some(verdict), evidence);
        // A field the contract refuses, such as one with control characters,
        // is left out on its own: the decision and the other field are kept.
        decision.target = target(record);
        if decision.validate().is_err() {
            decision.target = None;
        }
        decision.cause = record.call.as_ref().map(|call| Reference {
            source: TOOL_CALL.to_string(),
            id: call.clone(),
        });
        if decision.validate().is_err() {
            decision.cause = None;
        }
        // A decision that belongs to an approval is a version 3 record. One
        // the rules made on their own stays version 2, as before.
        if let Some(known) = &context.approval {
            decision.version = APPROVAL_VERSION;
            decision.approval = approval(known);
            if decision.approval.is_none() || decision.validate().is_err() {
                // A guard hands over nothing the contract refuses, so this
                // is for a value a later version adds. Leaving out one part
                // of an approval would state something else, so the whole
                // object goes and the record says it is not all there.
                decision.version = VERSION;
                decision.approval = None;
                decision.quality = Quality::Partial;
            }
        }
        let Ok(guard) = self.worker.lock() else {
            return;
        };
        let Some(worker) = guard.as_ref() else {
            return;
        };
        // Records lost since the last gap record. Losses include rejected
        // submissions and writes the database refused.
        let stats = worker.stats();
        let lost = stats.failed + stats.dropped;
        let unreported = lost - self.reported.load(Ordering::Relaxed);
        if unreported != 0 {
            let gap = self.event(
                Kind::Gap,
                Quality::Unknown,
                None,
                format!("lost:{unreported}"),
            );
            // A rejected gap is tried again before the next decision. Its
            // rejection is counted once and stands for this decision, which
            // the full queue would have refused as well.
            if worker.submit(gap) != Submit::Queued {
                return;
            }
            self.reported.store(lost, Ordering::Relaxed);
        }
        worker.submit(decision);
    }
}

/// The wire form of what the guard knows about an approval. None for a
/// response kind or a refusal this crate does not know: both enums may grow.
fn approval(from: &pasu_core::Approval) -> Option<Approval> {
    use pasu_core::ResponseKind as Core;
    let response_kind = match from.response {
        None => None,
        Some(Core::Approved) => Some(ResponseKind::Approved),
        Some(Core::Denied) => Some(ResponseKind::Denied),
        Some(Core::Expired) => Some(ResponseKind::Expired),
        Some(Core::Cancelled) => Some(ResponseKind::Cancelled),
        Some(Core::Disconnected) => Some(ResponseKind::Disconnected),
        Some(Core::Error) => Some(ResponseKind::Error),
        Some(Core::Unclassified) => Some(ResponseKind::Unclassified),
        Some(_) => return None,
    };
    let refusal = match from.refusal {
        None => None,
        Some(pasu_core::Refusal::ActorUnidentified) => Some(Refusal::ActorUnidentified),
        Some(_) => return None,
    };
    Some(Approval {
        request_id: from.request_id.clone(),
        response_kind,
        actor_id: from.actor.clone(),
        refusal,
    })
}

/// What was judged. An egress subject is `host:port`; anything else is a
/// tool name.
fn target(record: &AuditRecord) -> Option<Target> {
    if record.layer.contains("egress") {
        let (host, port) = record.subject.rsplit_once(':')?;
        return Some(Target::Endpoint {
            host: host.to_string(),
            port: port.parse().ok()?,
        });
    }
    Some(Target::Tool(record.subject.clone()))
}

fn now_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| {
        u64::try_from(d.as_nanos()).unwrap_or(u64::MAX - PRECISION_NS)
    })
}
