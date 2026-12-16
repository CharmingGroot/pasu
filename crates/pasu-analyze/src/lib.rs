//! Read stored records and describe what `pasu-correlation` finds in them.
//!
//! Inputs are opened read-only. A journal is read through
//! [`pasu_journal::Reader`], which neither reads nor moves the consumer
//! cursor, so this can run beside the guard that writes the journal.

use std::io::BufRead;
use std::path::Path;

use anyhow::Context as _;
use pasu_correlation::{
    Analysis, Cause, CauseLevel, Edge, Incident, Key, Level, Membership, Note, Reason,
};
use pasu_events::Event;
use pasu_journal::{Reader, Record};
use serde_json::{json, Value};

/// What was read, and what was not.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Input {
    pub records: Vec<Event>,
    /// Lines and rows that are not `pasu-events` records, such as four-field
    /// audit lines. They carry no time and no run, so they stay unattributed.
    pub skipped: u64,
    /// Journal rows evicted before they were read.
    pub evicted: u64,
}

impl Input {
    /// Add the observation lines of a JSONL file. Blank lines are ignored.
    ///
    /// # Errors
    /// When the file cannot be read.
    pub fn read_events(&mut self, path: &Path) -> anyhow::Result<()> {
        let file = std::fs::File::open(path)
            .with_context(|| format!("open events file {}", path.display()))?;
        for line in std::io::BufReader::new(file).lines() {
            let line = line.with_context(|| format!("read {}", path.display()))?;
            if line.trim().is_empty() {
                continue;
            }
            match Event::decode(&line) {
                Ok(event) => self.records.push(event),
                Err(_) => self.skipped += 1,
            }
        }
        Ok(())
    }

    /// Add every record of a journal, from the oldest row it still holds.
    ///
    /// # Errors
    /// When the file is not a journal or a stored record no longer validates.
    pub fn read_journal(&mut self, path: &Path) -> anyhow::Result<()> {
        let reader =
            Reader::open(path).with_context(|| format!("open journal {}", path.display()))?;
        let mut after = 0;
        loop {
            let page = reader
                .page(after, 256)
                .with_context(|| format!("read journal {}", path.display()))?;
            let Some((last, _)) = page.records.last() else {
                return Ok(());
            };
            after = *last;
            self.evicted += u64::try_from(page.missing).unwrap_or(0);
            for (_, record) in page.records {
                match record {
                    Record::Observation(event) => self.records.push(*event),
                    Record::Legacy(_) => self.skipped += 1,
                }
            }
        }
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
    }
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
    json!({"record": m.record.to_string(), "level": level(m.level), "reason": reason(&m.reason)})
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

/// The analysis as one JSON document. The same records give the same bytes.
#[must_use]
pub fn report(input: &Input, analysis: &Analysis) -> Value {
    json!({
        "rules": analysis.rules,
        "complete": analysis.complete() && input.evicted == 0,
        "input": {
            "records": input.records.len(),
            "skipped": input.skipped,
            "evicted": input.evicted,
        },
        "notes": analysis.notes.iter().map(note).collect::<Vec<_>>(),
        "incidents": analysis.incidents.iter().map(incident).collect::<Vec<_>>(),
        "unattributed": keys(&analysis.unattributed),
    })
}

/// One line per run and per relation, for reading in a terminal.
#[must_use]
pub fn summary(input: &Input, analysis: &Analysis) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} record(s) read, {} skipped, {} evicted before reading. Rules {}.",
        input.records.len(),
        input.skipped,
        input.evicted,
        analysis.rules
    );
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
