//! Read stored records and describe what `pasu-correlation` finds in them.
//!
//! Inputs are opened read-only. A journal is read through
//! [`pasu_journal::Reader`], which neither reads nor moves the consumer
//! cursor, so this can run beside the guard that writes the journal.

pub mod run_chain;

use std::collections::BTreeMap;
use std::io::{BufRead, Read};
use std::path::Path;

use anyhow::Context as _;
use pasu_correlation::{
    Analysis, Approval, Authorized, Cause, CauseLevel, Disagreement, Edge, Incident, Key, Level,
    Membership, Note, Outcome, Reason, ScopeResult, Unlinked, Unreferenced,
};
use pasu_events::{Clock, Event, Time};
use pasu_journal::{Anchoring, Chain, Finding, Reader, Record};
use serde_json::{json, Value};

/// The source every record read from an OTLP/JSON file gets. The file's own
/// content cannot choose another, so it cannot pass for a launcher or a
/// broker. The program refuses to trust this source as either.
pub const OTLP_SOURCE: &str = "app.otlp";
/// The most bytes read from one OTLP/JSON file.
pub const OTLP_FILE_LIMIT: u64 = 16 * 1024 * 1024;
/// The most bytes read from all OTLP/JSON files of one replay.
pub const OTLP_TOTAL_LIMIT: u64 = 64 * 1024 * 1024;

/// What the OTLP/JSON files held. Every count is of spans, except `files`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Otlp {
    pub files: u64,
    /// Bytes read, checked against the limits before any parsing.
    pub bytes: u64,
    /// Tool executions that became tool request records.
    pub tool_requests: u64,
    /// Spans that are not tool executions under the supported names.
    pub other_spans: u64,
    /// Tool executions that could not be used.
    pub rejected: u64,
    /// Tool executions that repeat another one exactly, in the same file or
    /// in another. Kept once.
    pub duplicates: u64,
    /// Of those, the repeats of a tool execution another file holds. The
    /// rest are the files' own, counted in [`OtlpInput::duplicates`].
    pub duplicates_between_files: u64,
    /// Tool executions that share a trace and span identifier with a
    /// different one. Both are kept, and the analysis uses neither.
    pub conflicts: u64,
    /// Parts of the files that are not what a trace export holds there.
    /// What they held was not read.
    pub malformed: u64,
    /// The same counts for each file, in the order read, under the path it
    /// was given by. Every file's records have the one source name, so the
    /// path is what tells them apart here. A conflict has no single file.
    pub inputs: Vec<OtlpInput>,
    /// The tool executions kept so far, by identifier. Only what OTLP files
    /// held: a record of the same source name read from a record file or a
    /// journal is no part of these counts.
    seen: BTreeMap<String, Vec<Event>>,
}

/// What one OTLP/JSON file held.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OtlpInput {
    pub path: String,
    pub bytes: u64,
    pub tool_requests: u64,
    pub other_spans: u64,
    pub rejected: u64,
    pub malformed: u64,
    /// Tool executions this file holds more than once, counted beyond the
    /// first. A repeat of what another file holds is not this file's: which
    /// of the two came first depends on the order they were read in.
    pub duplicates: u64,
}

impl Otlp {
    /// Whether every tool execution and every part of the files was read.
    #[must_use]
    pub fn whole(&self) -> bool {
        self.rejected == 0 && self.malformed == 0
    }
}

/// The collection time of OTLP/JSON input, as a record holds it.
///
/// # Errors
/// When no record can hold the time: a record's time is an interval of at
/// least one nanosecond, and this one would end past the last.
pub fn otlp_collected(unix_ns: u64) -> anyhow::Result<Time> {
    let time = Time {
        clock: Clock::Unix,
        ns: unix_ns,
        precision_ns: 1,
    };
    anyhow::ensure!(
        unix_ns.checked_add(time.precision_ns).is_some(),
        "--otlp-collected-unix-ns {unix_ns} is past the last time a record can hold"
    );
    Ok(time)
}

/// What was read, and what was not.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Input {
    pub records: Vec<Event>,
    /// Four-field audit lines and imported audit rows. They carry no time
    /// and no run, so they stay unattributed. Nothing is missing because of
    /// them: they are what a guard writes for a JSONL sink.
    pub legacy: u64,
    /// Lines that are neither: not JSON, a version this reader does not
    /// know, or a record the contract refuses. What they held was not read,
    /// so the result is incomplete.
    pub rejected: u64,
    /// Journal rows evicted before they were read.
    pub evicted: u64,
    /// The hash chain check of each journal, in the order given.
    pub chains: Vec<Chain>,
    /// For each journal, the rows read together with its chain check.
    pub journal_rows: Vec<u64>,
    /// Set once an OTLP/JSON file was read.
    pub otlp: Option<Otlp>,
}

impl Input {
    /// Add the observation lines of a JSONL file. Blank lines are ignored.
    ///
    /// # Errors
    /// When the file cannot be read.
    pub fn read_events(&mut self, path: &Path) -> anyhow::Result<()> {
        let file = std::fs::File::open(path)
            .with_context(|| format!("open events file {}", path.display()))?;
        let mut input = std::io::BufReader::new(file);
        let mut line = Vec::new();
        loop {
            line.clear();
            // One line and at most two bytes of ending more than a record
            // may hold. What is longer is not kept in memory.
            let read = (&mut input)
                .take(LINE_LIMIT as u64 + 1)
                .read_until(b'\n', &mut line)
                .with_context(|| format!("read {}", path.display()))?;
            if read == 0 {
                return Ok(());
            }
            if line.last() != Some(&b'\n') && line.len() > LINE_LIMIT {
                // Too long to be a line of anything: skip to its end.
                let rest = input
                    .skip_until(b'\n')
                    .with_context(|| format!("read {}", path.display()))?;
                let _ = rest;
                self.rejected += 1;
                continue;
            }
            // The line ending is removed once, as the journal import does:
            // a line feed and the carriage return before it, if any.
            if line.last() == Some(&b'\n') {
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
            }
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let record = std::str::from_utf8(&line)
                .ok()
                .and_then(|text| Event::decode(text).ok());
            match record {
                Some(event) => self.records.push(event),
                None if pasu_journal::audit_verdict(&line).is_some() => self.legacy += 1,
                None => self.rejected += 1,
            }
        }
    }

    /// Add the tool executions of one OTLP/JSON trace export.
    ///
    /// The file is one JSON object with `resourceSpans`, in UTF-8. Its size
    /// is checked before anything is parsed. `collected_ns` is when the
    /// export was collected, on the Unix clock: the file does not say, and
    /// neither the span times nor the present moment stand in for it.
    ///
    /// # Errors
    /// When the file cannot be read, is over a limit, is not UTF-8 or is not
    /// a trace export. The message names the file and never its content.
    pub fn read_otlp(&mut self, path: &Path, collected_ns: u64) -> anyhow::Result<()> {
        let name = path.display();
        // Before the file is opened: the time is wrong for every file.
        let collected = otlp_collected(collected_ns)?;
        let seen = self.otlp.get_or_insert_with(Otlp::default);
        let file =
            std::fs::File::open(path).with_context(|| format!("open OTLP/JSON file {name}"))?;
        // One byte past the limit is enough to know the file is too large,
        // whatever its metadata said and however it grows while being read.
        let mut bytes = Vec::new();
        file.take(OTLP_FILE_LIMIT + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("read OTLP/JSON file {name}"))?;
        let size = bytes.len() as u64;
        anyhow::ensure!(
            size <= OTLP_FILE_LIMIT,
            "OTLP/JSON file {name} is larger than the limit of {OTLP_FILE_LIMIT} bytes"
        );
        anyhow::ensure!(
            seen.bytes + size <= OTLP_TOTAL_LIMIT,
            "OTLP/JSON files together are larger than the limit of {OTLP_TOTAL_LIMIT} bytes, \
             reached at {name}"
        );
        seen.bytes += size;
        seen.files += 1;
        let text = String::from_utf8(bytes)
            .ok()
            .with_context(|| format!("OTLP/JSON file {name} is not UTF-8"))?;
        let read = pasu_observe::genai::tool_requests(&text, OTLP_SOURCE, collected)
            .ok()
            .with_context(|| {
                format!("{name} is not one OTLP/JSON trace export object with resourceSpans")
            })?;
        let mut input = OtlpInput {
            path: name.to_string(),
            bytes: size,
            tool_requests: read.events.len() as u64,
            other_spans: read.other_spans as u64,
            rejected: read.rejected as u64,
            malformed: read.malformed as u64,
            duplicates: 0,
        };
        // An exact repeat of a tool execution an OTLP file already gave is
        // dropped. Ones that differ are all kept, so the analysis reports
        // the conflict and uses none of them.
        let mut own: BTreeMap<String, Vec<Event>> = BTreeMap::new();
        let mut repeats = 0;
        for event in read.events {
            let mine = own.entry(event.id.clone()).or_default();
            if mine.contains(&event) {
                input.duplicates += 1;
            } else {
                mine.push(event.clone());
            }
            let group = seen.seen.entry(event.id.clone()).or_default();
            if group.contains(&event) {
                repeats += 1;
                continue;
            }
            group.push(event.clone());
            self.records.push(event);
        }
        seen.tool_requests += input.tool_requests;
        seen.other_spans += input.other_spans;
        seen.rejected += input.rejected;
        seen.malformed += input.malformed;
        seen.duplicates += repeats;
        seen.duplicates_between_files += repeats - input.duplicates;
        seen.conflicts = seen
            .seen
            .values()
            .filter(|group| group.len() > 1)
            .map(|group| group.len() as u64)
            .sum();
        seen.inputs.push(input);
        Ok(())
    }

    /// Add every record of a journal, from the oldest row it still holds.
    ///
    /// A row that is no record this version reads is counted as rejected,
    /// like such a line of a record file.
    ///
    /// # Errors
    /// When the file is not a journal or cannot be read, which includes a
    /// file another connection keeps locked.
    pub fn read_journal(&mut self, path: &Path) -> anyhow::Result<()> {
        let reader =
            Reader::open(path).with_context(|| format!("open journal {}", path.display()))?;
        // The check and the rows come from one read of the file. Checked
        // first and paged afterwards, a row committed in between would be
        // replayed under a check that never saw it.
        let snapshot = reader
            .snapshot(None)
            .with_context(|| format!("read journal {}", path.display()))?;
        self.evicted += u64::try_from(snapshot.missing).unwrap_or(0);
        self.rejected += snapshot.rejected.len() as u64;
        self.journal_rows.push(snapshot.rows());
        self.chains.push(snapshot.chain);
        for (_, record) in snapshot.records {
            match record {
                Record::Observation(event) => self.records.push(*event),
                Record::Legacy(_) => self.legacy += 1,
            }
        }
        Ok(())
    }
}

/// The longest line read whole: a record of the size limit and the two
/// bytes of a line ending.
const LINE_LIMIT: usize = pasu_events::MAX_BYTES + 2;

impl Input {
    /// Whether everything offered was read. False when a line was rejected,
    /// a journal row was evicted before it was read, or an OTLP/JSON file
    /// held a tool execution or a part that could not be used.
    #[must_use]
    pub fn whole(&self) -> bool {
        self.rejected == 0 && self.evicted == 0 && self.otlp.as_ref().is_none_or(Otlp::whole)
    }
}

fn level(level: Level) -> &'static str {
    match level {
        Level::Confirmed => "confirmed",
        Level::Candidate => "candidate",
        Level::Unknown => "unknown",
    }
}

fn cause_level(level: CauseLevel) -> &'static str {
    match level {
        CauseLevel::Confirmed => "confirmed",
        CauseLevel::Candidate => "candidate",
        CauseLevel::Unknown => "unknown",
        CauseLevel::None => "none",
    }
}

fn reason(reason: &Reason) -> Value {
    match reason {
        Reason::Contained => json!({"rule": "contained"}),
        Reason::NotFullyBounded => json!({"rule": "not_fully_bounded"}),
        Reason::Gap(gap) => json!({"rule": "gap", "record": gap.to_string()}),
        Reason::NoLifetime => json!({"rule": "no_lifetime"}),
        Reason::Worker(start) => json!({"rule": "worker", "record": start.to_string()}),
        Reason::ClaimedForRun => json!({"rule": "claimed_for_run"}),
        Reason::NoCall => json!({"rule": "no_call"}),
    }
}

fn note(note: &Note) -> Value {
    match note {
        Note::Truncated { read, left_out } => {
            json!({"kind": "truncated", "read": read, "left_out": left_out})
        }
        Note::Conflict(key) => json!({"kind": "conflict", "record": key.to_string()}),
        Note::Invalid(key) => json!({"kind": "invalid", "record": key.to_string()}),
        Note::UnusableLifetime(key) => {
            json!({"kind": "unusable_lifetime", "record": key.to_string()})
        }
        Note::AmbiguousRun(run) => json!({"kind": "ambiguous_run", "run": run}),
        Note::Gap(key) => json!({"kind": "gap", "record": key.to_string()}),
        Note::OpenRun(run) => json!({"kind": "open_run", "run": run}),
        Note::AmbiguousCall(id) => json!({"kind": "ambiguous_call", "call": id}),
        Note::UnrecordedRun(run) => json!({"kind": "unrecorded_run", "run": run}),
        Note::ApprovalConflict {
            source,
            request,
            why,
            records,
        } => json!({
            "kind": "approval_conflict",
            "source": source,
            "request": request,
            "why": match why {
                Disagreement::Repeated => "repeated",
                Disagreement::Target => "target",
                Disagreement::Call => "call",
            },
            "records": keys(records),
        }),
        Note::PartialDecision(key) => {
            json!({"kind": "partial_decision", "record": key.to_string()})
        }
    }
}

/// A chain check as JSON. `verified` is true only for an intact chain.
#[must_use]
pub fn chain(chain: &Chain) -> Value {
    let finding = match &chain.finding {
        Finding::Intact => json!({"kind": "intact"}),
        Finding::NoChain => json!({"kind": "no_chain"}),
        Finding::Altered { seq } => json!({"kind": "altered", "seq": seq}),
        Finding::Missing { from, to } => json!({"kind": "missing", "from": from, "to": to}),
    };
    json!({
        "verified": chain.finding == Finding::Intact,
        "finding": finding,
        "store": chain.store,
        "first": chain.first,
        "records": chain.records,
        "unchained": chain.unchained,
        "head": chain.head,
    })
}

/// One line that says what a chain check found and what it cannot rule out.
#[must_use]
pub fn chain_line(chain: &Chain, expected_head: Option<&str>) -> String {
    match (&chain.finding, &chain.head) {
        (Finding::Intact, Some(head)) => {
            let anchored = match expected_head {
                Some(want) if want.eq_ignore_ascii_case(head) => {
                    "The head matches the one supplied.".to_string()
                }
                Some(_) => "The head DIFFERS from the one supplied.".to_string(),
                None => "No head was supplied, so a rewrite of the whole file or the removal \
                         of its newest records cannot be ruled out."
                    .to_string(),
            };
            format!(
                "intact: {} record(s) from sequence {}, {} outside the chain. head {head}. {anchored}",
                chain.records, chain.first, chain.unchained
            )
        }
        (Finding::Altered { seq }, _) => format!(
            "ALTERED at sequence {seq}: the record or its link is not what was written. \
             {} record(s) before it verify.",
            chain.records
        ),
        (Finding::Missing { from, to }, _) => format!(
            "MISSING sequence {from} to {to}: records were removed outside retention. \
             {} record(s) before them verify.",
            chain.records
        ),
        _ => "no chain: the file was written before chains existed and nothing can be said."
            .to_string(),
    }
}

/// How a journal relates to an anchor, as JSON. `anchored_through` is the
/// last sequence number tied to the anchor and `local_only` counts the
/// records after it, which are checked against nothing outside the file.
#[must_use]
pub fn anchoring(found: &Anchoring) -> Value {
    match found {
        Anchoring::Matches { seq, after } => {
            json!({"status": "matches", "anchored_through": seq, "local_only": after})
        }
        Anchoring::Conflict { seq } => json!({"status": "conflict", "seq": seq}),
        Anchoring::Ahead { seq, last } => json!({"status": "ahead", "seq": seq, "last": last}),
        Anchoring::Older { seq, first } => {
            json!({"status": "older_than_retained", "seq": seq, "first": first})
        }
        Anchoring::OtherStore => json!({"status": "other_store"}),
        Anchoring::NotReached { seq } => json!({"status": "not_reached", "seq": seq}),
    }
}

/// One line for an anchor comparison. The anchor is only as trustworthy as
/// the place it was kept: a file the journal's writer can change proves
/// nothing.
#[must_use]
pub fn anchoring_line(found: &Anchoring) -> String {
    match found {
        Anchoring::Matches { seq, after } => format!(
            "anchor matches at sequence {seq}. {after} later record(s) are checked \
             against each other only."
        ),
        Anchoring::Conflict { seq } => format!(
            "anchor CONFLICT at sequence {seq}: this store has another link there. \
             The file was rewritten."
        ),
        Anchoring::Ahead { seq, last } => format!(
            "anchor is AHEAD: it names sequence {seq} and the store ends at {last}. \
             Newer records were removed or an older copy was restored."
        ),
        Anchoring::Older { seq, first } => format!(
            "anchor cannot be connected: it names sequence {seq} and retention left \
             records from {first}. Nothing is confirmed."
        ),
        Anchoring::OtherStore => {
            "anchor belongs to another store or kind of chain. Nothing is confirmed.".to_string()
        }
        Anchoring::NotReached { seq } => {
            format!("anchor at sequence {seq} is not reached: the chain breaks before it.")
        }
    }
}

/// Whether a check passes: intact, and equal to the expected head if given.
#[must_use]
pub fn chain_passes(chain: &Chain, expected_head: Option<&str>) -> bool {
    chain.finding == Finding::Intact
        && expected_head.is_none_or(|want| {
            chain
                .head
                .as_deref()
                .is_some_and(|head| head.eq_ignore_ascii_case(want))
        })
}

fn keys(keys: &[Key]) -> Vec<String> {
    keys.iter().map(ToString::to_string).collect()
}

fn edge(edge: &Edge) -> Value {
    let process = |p: &pasu_correlation::ProcessId| json!({"pid": p.pid, "start_ns": p.start_ns});
    match edge {
        Edge::Spawned {
            parent,
            child,
            record,
        } => json!({"kind": "spawned", "parent": process(parent), "child": process(child),
            "record": record.to_string()}),
        Edge::Opened {
            process: by,
            path,
            record,
        } => json!({"kind": "opened", "process": process(by), "path": path,
            "record": record.to_string()}),
        Edge::Connected {
            process: by,
            host,
            port,
            record,
        } => json!({"kind": "connected", "process": process(by), "host": host, "port": port,
            "record": record.to_string()}),
    }
}

fn membership(m: &Membership) -> Value {
    let mut out = json!({"record": m.record.to_string(), "level": level(m.level), "reason": reason(&m.reason)});
    // Present only where the two were read apart, so a membership decided
    // by one quality is the bytes it was.
    if let Some(axes) = m.axes {
        out["evidence_quality"] = json!({"run": axes.run, "target": axes.target});
    }
    out
}

fn scope_result(result: ScopeResult) -> &'static str {
    match result {
        ScopeResult::Inside => "inside",
        ScopeResult::Outside => "outside",
        ScopeResult::NotComparable => "not_comparable",
        ScopeResult::OnBoundary => "on_boundary",
        ScopeResult::Unknown => "unknown",
        ScopeResult::Expired => "expired",
        ScopeResult::NotInForce => "not_in_force",
        ScopeResult::Withdrawn => "withdrawn",
        ScopeResult::PolicyChanged => "policy_changed",
        ScopeResult::NotExecuted => "not_executed",
    }
}

/// One call scope. When some input was not read, a withdrawal, a change of
/// policy or the run itself may be among it: a scope is then not reported
/// as kept, and a request not as one that never ran.
fn authorization(a: &Authorized, whole: bool) -> Value {
    let unread = !whole && matches!(a.result, ScopeResult::Inside | ScopeResult::NotExecuted);
    json!({
        "scope": a.scope.to_string(),
        "decision": a.decision.as_ref().map(ToString::to_string),
        "result": if unread { "not_comparable" } else { scope_result(a.result) },
        "reason": if unread { "input_incomplete" } else { a.reason },
        "execution": a.execution.as_ref().map(ToString::to_string),
        "answer": a.answer.as_ref().map(ToString::to_string),
        "withdrawals": keys(&a.withdrawals),
    })
}

fn cause(c: &Cause) -> Value {
    json!({
        "action": c.action.to_string(),
        "level": cause_level(c.level),
        "calls": c.calls.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "reason": reason(&c.reason),
        "evidence": keys(&c.evidence),
        "excluded": c.excluded.iter().map(|e| json!({
            "call": e.call.to_string(),
            "why": match e.why {
                pasu_correlation::incident::Exclusion::OtherRun => "other_run",
                pasu_correlation::incident::Exclusion::UnrecordedRun => "unrecorded_run",
                pasu_correlation::incident::Exclusion::OutsideWorker => "outside_worker",
            },
        })).collect::<Vec<_>>(),
    })
}

fn incident(incident: &Incident) -> Value {
    json!({
        "run": incident.run,
        "complete": incident.complete,
        "observed": incident.graph.edges.iter().map(edge).collect::<Vec<_>>(),
        "memberships": incident.memberships.iter().map(membership).collect::<Vec<_>>(),
        "references": incident.references.iter().map(|r| json!({
            "call": r.call.to_string(),
            "requests": keys(&r.requests),
            "decisions": keys(&r.decisions),
        })).collect::<Vec<_>>(),
        "causes": incident.causes.iter().map(cause).collect::<Vec<_>>(),
    })
}

fn outcome(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Allowed => "allowed",
        Outcome::Denied => "denied",
        Outcome::Unanswered => "unanswered",
    }
}

/// One request for approval. The response, whether an approver was
/// identified and the guard's verdict are separate fields: none is derived
/// from another here.
///
/// `outcome` is what the guard recorded. `actor_identified` and `refusal`
/// say whether an approval behind it named anyone. `answer_may_be_unread`
/// is true for a request with no answer when some input was not read: the
/// answer may be among it, which is not the same as nobody having answered.
fn approval(a: &Approval, whole: bool) -> Value {
    json!({
        "source": a.source,
        "request_id": a.request,
        "ask": a.ask.as_ref().map(ToString::to_string),
        "answer": a.answer.as_ref().map(ToString::to_string),
        "outcome": outcome(a.outcome),
        "response_kind": a.response,
        "actor_identified": a.actor.is_some(),
        "actor_id": a.actor,
        "refusal": a.refusal,
        "target": a.target,
        "target_from": a.target_from.as_ref().map(ToString::to_string),
        "call": a.call,
        "call_from": a.call_from.as_ref().map(ToString::to_string),
        "answer_may_be_unread": a.outcome == Outcome::Unanswered && !whole,
    })
}

/// What each record is and when it occurred, by its key, so that a reader of
/// the report orders and labels what the report names without opening the
/// input again. A key that two differing records share, and a record the
/// contract refuses, has no entry: no one time is its own.
fn record_index(records: &[Event]) -> Value {
    let mut unique: BTreeMap<String, Option<&Event>> = BTreeMap::new();
    for event in records {
        let key = Key::of(event).to_string();
        match unique.get(&key) {
            None => {
                unique.insert(key, Some(event));
            }
            Some(Some(seen)) if *seen == event => {}
            Some(_) => {
                unique.insert(key, None);
            }
        }
    }
    unique
        .into_iter()
        .filter_map(|(key, event)| Some((key, event.filter(|e| e.validate().is_ok())?)))
        .map(|(key, event)| {
            let mut entry = json!({
                "kind": event.kind,
                "occurred": event.occurred,
                "quality": event.quality,
                "evidence": event.evidence,
                "verdict": event.verdict,
                "target": event.target,
            });
            // Stated for a record of version 4 only: which reading applied
            // to a record can be told, and an earlier record is the bytes
            // it was.
            if event.version >= pasu_events::AUTHORIZATION_VERSION {
                entry["contract_version"] = event.version.into();
            }
            (key, entry)
        })
        .collect::<serde_json::Map<String, Value>>()
        .into()
}

/// A tool request that names no call: what it is and when, and never what
/// the application sent with it.
fn unlinked(request: &Unlinked) -> Value {
    let mut out = json!({
        "record": request.record.to_string(),
        "source": request.record.source,
        "evidence": request.evidence,
        "tool": request.tool,
        "occurred": request.occurred,
        "quality": request.quality,
        "reason": match request.why {
            Unreferenced::MissingCallId => "missing_call_id",
        },
    });
    if let Some(run) = &request.claimed_run {
        out["claimed_run"] = run.as_str().into();
    }
    out
}

/// The analysis as one JSON document. The same records give the same bytes.
#[must_use]
pub fn report(input: &Input, analysis: &Analysis) -> Value {
    // `skipped` is every line that is no record. `legacy` of them are
    // audit lines, which lose nothing. `rejected` were not read.
    let mut read = json!({
        "records": input.records.len(),
        "skipped": input.legacy + input.rejected,
        "legacy": input.legacy,
        "rejected": input.rejected,
        "evicted": input.evicted,
    });
    // Present only when an OTLP/JSON file was given, so a replay of events
    // and journals alone prints what it always did.
    if let Some(otlp) = &input.otlp {
        read["otlp"] = json!({
            "source": OTLP_SOURCE,
            "files": otlp.files,
            "bytes": otlp.bytes,
            "tool_requests": otlp.tool_requests,
            "other_spans": otlp.other_spans,
            "rejected": otlp.rejected,
            "duplicates": otlp.duplicates,
            "duplicates_between_files": otlp.duplicates_between_files,
            "conflicts": otlp.conflicts,
            "malformed": otlp.malformed,
            "inputs": otlp
                .inputs
                .iter()
                .map(|input| {
                    json!({
                        "path": input.path,
                        "bytes": input.bytes,
                        "tool_requests": input.tool_requests,
                        "other_spans": input.other_spans,
                        "rejected": input.rejected,
                        "malformed": input.malformed,
                        "duplicates": input.duplicates,
                    })
                })
                .collect::<Vec<_>>(),
        });
    }
    let whole = input.whole();
    let mut out = json!({
        "rules": analysis.rules,
        "complete": analysis.complete() && input.whole(),
        "input": read,
        // A quality of the stored file, apart from every relation: an intact
        // chain raises no level and a broken one is not hidden.
        // `rows` were read in the same transaction as the check, so the
        // finding is about exactly the rows that were replayed.
        "integrity": input
            .chains
            .iter()
            .zip(&input.journal_rows)
            .map(|(checked, rows)| {
                let mut out = chain(checked);
                out["rows"] = (*rows).into();
                out
            })
            .collect::<Vec<_>>(),
        "notes": analysis.notes.iter().map(note).collect::<Vec<_>>(),
        "incidents": analysis.incidents.iter().map(incident).collect::<Vec<_>>(),
        "unattributed": keys(&analysis.unattributed),
        "approvals": analysis
            .approvals
            .iter()
            .map(|a| approval(a, whole))
            .collect::<Vec<_>>(),
    });
    out["record_index"] = record_index(&input.records);
    // Each present only when it has an entry, so a result without one is
    // the bytes it was. A reader takes a missing list for an empty one.
    if !analysis.authorizations.is_empty() {
        out["authorizations"] = analysis
            .authorizations
            .iter()
            .map(|a| authorization(a, whole))
            .collect();
    }
    if !analysis.unlinked.is_empty() {
        out["unlinked_tool_requests"] = analysis.unlinked.iter().map(unlinked).collect();
    }
    if !analysis.gaps.is_empty() {
        out["gaps"] = analysis
            .gaps
            .iter()
            .map(|gap| {
                json!({
                    "record": gap.record.to_string(),
                    "evidence": gap.evidence,
                    "occurred": gap.occurred,
                })
            })
            .collect();
    }
    out
}

/// One line per run and per relation, for reading in a terminal.
#[must_use]
pub fn summary(input: &Input, analysis: &Analysis) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} record(s) read, {} audit line(s) without time or run, {} line(s) REJECTED, \
         {} evicted before reading. Rules {}.",
        input.records.len(),
        input.legacy,
        input.rejected,
        input.evicted,
        analysis.rules
    );
    if let Some(otlp) = &input.otlp {
        let _ = writeln!(
            out,
            "OTLP/JSON: {} file(s), {} tool request(s) as source {OTLP_SOURCE}, {} other span(s), \
             {} REJECTED, {} part(s) MALFORMED, {} duplicate(s) dropped ({} between files), \
             {} in conflict. \
             These are application claims.",
            otlp.files,
            otlp.tool_requests,
            otlp.other_spans,
            otlp.rejected,
            otlp.malformed,
            otlp.duplicates,
            otlp.duplicates_between_files,
            otlp.conflicts
        );
        for file in &otlp.inputs {
            let _ = writeln!(
                out,
                "  {}: {} tool request(s), {} other span(s), {} rejected, {} malformed, \
                 {} duplicate(s) of its own",
                file.path,
                file.tool_requests,
                file.other_spans,
                file.rejected,
                file.malformed,
                file.duplicates
            );
        }
        if !otlp.whole() {
            let _ = writeln!(
                out,
                "INCOMPLETE: some OTLP/JSON input was not read. What it held is not in this result."
            );
        }
    }
    for (checked, rows) in input.chains.iter().zip(&input.journal_rows) {
        let _ = writeln!(
            out,
            "journal {} {rows} row(s) replayed, read together with this check.",
            chain_line(checked, None)
        );
    }
    for incident in &analysis.incidents {
        let state = if incident.complete {
            "complete"
        } else {
            "incomplete"
        };
        let _ = writeln!(out, "run {} ({state})", incident.run);
        for cause in &incident.causes {
            let run = incident
                .memberships
                .iter()
                .find(|m| m.record == cause.action)
                .map_or("unknown", |m| level(m.level));
            let calls: Vec<String> = cause.calls.iter().map(ToString::to_string).collect();
            let _ = writeln!(
                out,
                "  {}  run membership: {run}  cause: {} [{}]",
                cause.action,
                cause_level(cause.level),
                calls.join(", ")
            );
        }
    }
    for a in &analysis.approvals {
        let response = a
            .response
            .and_then(|kind| serde_json::to_value(kind).ok())
            .and_then(|kind| kind.as_str().map(str::to_string))
            .unwrap_or_else(|| "none recorded".to_string());
        let by = a.actor.as_deref().unwrap_or("nobody identified");
        let unread = if a.outcome == Outcome::Unanswered && !input.whole() {
            "  (some input was not read: an answer may be among it)"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "approval {}/{}  recorded outcome: {}  response: {response}  approver: {by}{unread}",
            a.source,
            a.request,
            outcome(a.outcome)
        );
    }
    for a in &analysis.authorizations {
        let shown = authorization(a, input.whole());
        let _ = writeln!(
            out,
            "scope {}  result: {}  reason: {}",
            a.scope,
            shown["result"].as_str().unwrap_or_default(),
            shown["reason"].as_str().unwrap_or_default()
        );
    }
    for request in &analysis.unlinked {
        let _ = writeln!(
            out,
            "tool request {} names no call: linked to no decision and no action",
            request.record
        );
    }
    if !analysis.unattributed.is_empty() {
        let _ = writeln!(
            out,
            "{} host record(s) belong to no recorded run",
            analysis.unattributed.len()
        );
    }
    for item in &analysis.notes {
        let _ = writeln!(out, "note: {}", note(item));
    }
    out
}
