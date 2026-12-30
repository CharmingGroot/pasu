//! An operator's chainette rules, evaluated over the records of one run.
//!
//! A match says that records of the run satisfy the conditions of a rule. It is a reading of the records and no evidence of
//! its own: it raises no level, and nothing here is read back by the
//! analysis or by a guard.
//!
//! Every run is evaluated by itself, so no rule can relate the records of
//! two runs, whatever it leaves out. Only host records the analysis placed in
//! the run are given to the engine. They share one boot clock. What an
//! application said is on another clock and names no process. A match that
//! rests on a record placed as a candidate is a candidate.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use chainette::{
    Correlator, Event as Input, Functions, Number, Report, RuleSet, Timestamp, Topology,
};
use pasu_correlation::{Analysis, CauseLevel, Edge, Incident, Key, Level, Note, ProcessId};
use pasu_events::{Clock, Event, Kind, Target, Time};
use serde_json::{json, Value};

use crate::classify::{Classifier, Label};

/// The engine, as a report names it. The dependency is pinned to it.
pub const ENGINE: &str = "chainette/0.6.0";
/// The most bytes read from one rule or classification file.
pub const FILE_LIMIT: u64 = 1024 * 1024;
/// The link from a process to one it started.
pub const SPAWNED: &str = "spawned";

const NS_PER_MS: u64 = 1_000_000;

/// The rules of one replay, checked before any input is read.
#[derive(Debug, Clone)]
pub struct Rules {
    set: RuleSet,
    comparisons: u64,
    classifier: Option<Classifier>,
}

impl Rules {
    /// Read rule files. Their order has no effect.
    ///
    /// # Errors
    /// When a file cannot be read, is over [`FILE_LIMIT`] or holds a rule
    /// the engine refuses, or when a rule uses a link or a group that a run
    /// does not have.
    pub fn read(paths: &[PathBuf], comparisons: u64) -> anyhow::Result<Self> {
        let mut texts = Vec::new();
        for path in paths {
            let (name, text) = (path.display().to_string(), read_limited(path, "rule")?);
            anyhow::ensure!(
                !has_period(&yaml_serde::from_str(&text).with_context(|| format!("read rule file {name}"))?),
                "rule file {name} limits a rule or an exception with `valid`, but the records of a run are on the boot clock and have no date"
            );
            texts.push((name, text));
        }
        let (set, _) =
            RuleSet::from_yaml_files(texts, Functions::new()).context("read the rule files")?;
        set.check_topology(&topology(&[])?)
            .context("the only link of a run is `spawned`, and it has no groups")?;
        Ok(Self {
            set,
            comparisons,
            classifier: None,
        })
    }

    /// Give every record the labels of `classifier` before the rules.
    #[must_use]
    pub fn with_classifier(mut self, classifier: Option<Classifier>) -> Self {
        self.classifier = classifier;
        self
    }

    /// Evaluate every run of `analysis`. `records` are the records it was
    /// made from, and `whole` says whether all of the input was read.
    ///
    /// # Errors
    /// When the engine refuses an event, which none of a valid record is.
    pub fn evaluate(
        &self,
        records: &[Event],
        analysis: &Analysis,
        whole: bool,
    ) -> anyhow::Result<Value> {
        // A record in conflict is in no membership, so the key finds one.
        let by_key: BTreeMap<Key, &Event> = records.iter().map(|e| (Key::of(e), e)).collect();
        let lifetimes = lifetimes(records);
        // Such a record says nothing, not even which run it was about.
        let unused = analysis
            .notes
            .iter()
            .any(|note| matches!(note, Note::Conflict(_) | Note::Invalid(_)));
        let runs = analysis
            .incidents
            .iter()
            .map(|incident| {
                let mut doubt = BTreeSet::new();
                if !whole {
                    doubt.insert("input_incomplete");
                }
                if !incident.complete {
                    doubt.insert("run_incomplete");
                }
                if unused {
                    doubt.insert("records_not_used");
                }
                let open = analysis
                    .notes
                    .contains(&Note::OpenRun(incident.run.clone()));
                if lost_during(analysis, lifetimes.get(incident.run.as_str()), open) {
                    doubt.insert("records_lost");
                }
                self.run(incident, &by_key, doubt, open)
                    .with_context(|| format!("evaluate the rules over run {}", incident.run))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let mut rules: Vec<_> = self
            .set
            .rules()
            .iter()
            .map(|rule| (rule.id(), rule.version()))
            .collect();
        rules.sort_unstable();
        let mut disabled: Vec<_> = self
            .set
            .disabled()
            .iter()
            .map(|rule| (rule.id(), rule.version()))
            .collect();
        disabled.sort_unstable();
        Ok(json!({
            "engine": ENGINE,
            "classifier": self.classifier.as_ref().map(Classifier::describe),
            "rules": rules.iter().map(|(id, version)| named(id, *version)).collect::<Vec<_>>(),
            "disabled": disabled.iter().map(|(id, version)| named(id, *version)).collect::<Vec<_>>(),
            "runs": runs,
        }))
    }

    fn run(
        &self,
        incident: &Incident,
        by_key: &BTreeMap<Key, &Event>,
        mut doubt: BTreeSet<&'static str>,
        open: bool,
    ) -> anyhow::Result<Value> {
        // A call an application claims is no value: only a worker lifetime
        // confirms one.
        let calls: BTreeMap<&Key, &str> = incident
            .causes
            .iter()
            .filter(|cause| cause.level == CauseLevel::Confirmed)
            .filter_map(|cause| Some((&cause.action, cause.calls.first()?.id.as_str())))
            .collect();
        let mut seen = Seen::default();
        let mut events = Vec::new();
        let (mut candidates, mut left_out, mut unclassified) = (0_u64, 0_u64, 0_u64);
        let mut tags: BTreeMap<String, u64> = BTreeMap::new();
        for member in &incident.memberships {
            let usable = by_key
                .get(&member.record)
                .and_then(|event| Some((event, event.process?)))
                .filter(|(event, _)| event.occurred.clock == Clock::Boot);
            let Some((event, process)) = usable else {
                left_out += 1;
                continue;
            };
            let process = ProcessId {
                pid: process.pid,
                start_ns: process.start_ns,
            };
            let mut input = seen.add(
                &member.record,
                event,
                process,
                calls.get(&member.record).copied(),
            )?;
            if member.level != Level::Confirmed {
                seen.doubts.insert(
                    input.id().to_string(),
                    BTreeSet::from(["membership_not_confirmed"]),
                );
                candidates += 1;
            }
            if let Some(classifier) = &self.classifier {
                if let Some(labels) = classifier.labels(&described(event)) {
                    // A tag given twice is one tag.
                    for tag in labels.tags.into_iter().collect::<BTreeSet<_>>() {
                        *tags.entry(tag.clone()).or_default() += 1;
                        input = input.with_tag(tag);
                    }
                    for (name, value) in labels.values {
                        input = match value {
                            Label::Text(text) => input.with_value(name, text),
                            Label::Number(number) => match Number::new(number) {
                                Some(number) => input.with_value(name, number),
                                None => input,
                            },
                        };
                    }
                } else {
                    unclassified += 1;
                }
            }
            events.push(input);
        }
        let evaluated = events.len();
        // After its end a run holds no further action, so every time limit
        // is decided. Before it, none past the last record is.
        let as_of = if open {
            events.iter().map(Input::at).max().unwrap_or_default()
        } else {
            Timestamp::from_millis(i64::MAX)
        };
        let report = Correlator::new(self.set.clone(), topology(&incident.graph.edges)?)?
            .with_max_comparisons(self.comparisons)
            .run(events, as_of)?;

        if unclassified != 0 {
            doubt.insert("records_not_classified");
        }
        // One of them could be what a rule requires to be absent.
        if left_out != 0 {
            doubt.insert("records_left_out");
        }
        let findings = seen.findings(&report, &doubt);
        Ok(json!({
            "run": incident.run,
            "evaluated": evaluated,
            "candidates": candidates,
            "unclassified": unclassified,
            // How many records have each tag, to see what a configuration did.
            "tags": tags,
            "left_out": left_out,
            "findings": findings,
            "groups": seen.groups(&report),
            // Would match if nothing followed. The run has no end record.
            "pending": report.pending().iter().map(|p| json!({
                "rule": p.rule(),
                "version": p.version(),
                "records": seen.matched(p.events()),
            })).collect::<Vec<_>>(),
            // Without a result because of a limit, which is not the same as
            // having matched nothing.
            "skipped": report.skipped().iter().map(|s| named(s.rule(), s.version()))
                .collect::<Vec<_>>(),
            // A result an exception left out, with the reason its author gave.
            "excluded": report.excluded().iter().map(|e| json!({
                "rule": e.rule(),
                "version": e.version(),
                "reason": e.reason(),
                "records": seen.keys(e.events()),
            })).collect::<Vec<_>>(),
            "warnings": report.warnings().iter().map(ToString::to_string).collect::<Vec<_>>(),
        }))
    }
}

/// Whether a rule or an exception holds for a period only. In the format, no
/// other `valid` has keys below it.
fn has_period(value: &yaml_serde::Value) -> bool {
    match value {
        yaml_serde::Value::Mapping(map) => map.iter().any(|(key, value)| {
            (key.as_str() == Some("valid") && value.is_mapping()) || has_period(value)
        }),
        yaml_serde::Value::Sequence(items) => items.iter().any(has_period),
        _ => false,
    }
}

/// When each run began and ended, as the widest interval its records give.
/// Anyone may claim a run, and a false claim can only widen it.
fn lifetimes(records: &[Event]) -> BTreeMap<&str, (u64, u64)> {
    let mut out = BTreeMap::new();
    for event in records {
        if let (Kind::RunStart | Kind::RunEnd, Some(run)) = (event.kind, &event.claimed_run) {
            let (from, until) = (event.occurred.ns, end(event.occurred));
            let bounds = out.entry(run.as_str()).or_insert((from, until));
            *bounds = (bounds.0.min(from), bounds.1.max(until));
        }
    }
    out
}

fn end(time: Time) -> u64 {
    time.ns.saturating_add(time.precision_ns)
}

/// Whether a collection gap touches the run. The analysis lowers what a gap
/// overlaps, and a gap that overlaps no record lowers nothing. A rule can ask
/// for an absence, so here it counts. After the last record of a run with no
/// end every gap does.
fn lost_during(analysis: &Analysis, lifetime: Option<&(u64, u64)>, open: bool) -> bool {
    let (from, until) = match lifetime {
        Some((from, until)) => (*from, if open { u64::MAX } else { *until }),
        None => (0, u64::MAX),
    };
    analysis.gaps.iter().any(|gap| {
        gap.occurred.clock != Clock::Boot || (gap.occurred.ns < until && from < end(gap.occurred))
    })
}

fn named(id: &str, version: u32) -> Value {
    json!({"id": id, "version": version})
}

/// The processes of a run and which started which.
///
/// The first link is there so that the kind of link exists in a run with no
/// spawn record. No event occurs at either of its ends.
fn topology(edges: &[Edge]) -> anyhow::Result<Topology> {
    let mut out = Topology::builder().link("run", SPAWNED, "process");
    for edge in edges {
        if let Edge::Spawned { parent, child, .. } = edge {
            if parent != child {
                out = out.link(entity(*parent), SPAWNED, entity(*child));
            }
        }
    }
    Ok(out.build()?)
}

/// A process keeps its identity when its number is used again.
fn entity(process: ProcessId) -> String {
    format!("{}@{}", process.pid, process.start_ns)
}

/// One name per record: a `/` in a source cannot pass for the separator.
fn event_id(key: &Key) -> String {
    let source = key.source.replace('%', "%25").replace('/', "%2F");
    format!("{source}/{}", key.id)
}

/// What the engine was given and what it made, by the identifiers it uses.
#[derive(Debug, Default)]
struct Seen {
    records: BTreeMap<String, Key>,
    processes: BTreeMap<String, ProcessId>,
    /// The milliseconds a record may have occurred in, the last one excluded.
    times: BTreeMap<String, (u64, u64)>,
    /// The records each created event was made from, over any number of rules.
    made: BTreeMap<String, Vec<String>>,
    /// What keeps an event from giving more than a candidate.
    doubts: BTreeMap<String, BTreeSet<&'static str>>,
}

impl Seen {
    fn add(
        &mut self,
        key: &Key,
        event: &Event,
        process: ProcessId,
        call: Option<&str>,
    ) -> anyhow::Result<Input> {
        let (id, entity) = (event_id(key), entity(process));
        let from = event.occurred.ns / NS_PER_MS;
        let until = end(event.occurred).div_ceil(NS_PER_MS);
        let mut out = Input::new(
            id.as_str(),
            kind(event.kind),
            entity.as_str(),
            Timestamp::from_millis(i64::try_from(from)?),
        );
        match &event.target {
            Some(Target::Path(path)) => out = out.with_value("path", path.as_str()),
            Some(Target::Endpoint { host, port }) => {
                out = out.with_value("host", host.as_str());
                if let Some(port) = Number::new(f64::from(*port)) {
                    out = out.with_value("port", port);
                }
            }
            Some(Target::Tool(_)) | None => {}
        }
        if let Some(call) = call {
            out = out.with_value("call", call);
        }
        self.records.insert(id.clone(), key.clone());
        self.processes.insert(entity, process);
        self.times.insert(id, (from, until));
        Ok(out)
    }

    /// Every created event, in the order of the engine: a rule comes after
    /// the rules whose events it uses.
    fn findings(&mut self, report: &Report, doubt: &BTreeSet<&'static str>) -> Vec<Value> {
        let mut out = Vec::new();
        for finding in report.created() {
            let event = finding.event();
            let mut why = doubt.clone();
            if self.order_is_open(finding.events()) {
                why.insert("order_not_resolved");
            }
            for id in finding.events().values().flatten() {
                why.extend(self.doubts.get(id).into_iter().flatten());
            }
            let process = self
                .processes
                .get(event.entity())
                .map(|p| json!({"pid": p.pid, "start_ns": p.start_ns}));
            out.push(json!({
                "id": event.id(),
                "rule": finding.rule(),
                "version": finding.version(),
                "kind": event.kind(),
                "process": process,
                "records": self.matched(finding.events()),
                "used": finding.is_used(),
                "level": if why.is_empty() { "matched" } else { "candidate" },
                "why": why,
            }));
            let all: Vec<String> = finding.events().values().flatten().cloned().collect();
            self.made.insert(event.id().to_string(), self.keys(&all));
            if let Ok(at) = u64::try_from(event.at().as_millis()) {
                self.times.insert(event.id().to_string(), (at, at + 1));
            }
            self.doubts.insert(event.id().to_string(), why);
        }
        out
    }

    fn matched(&self, events: &BTreeMap<String, Vec<String>>) -> BTreeMap<String, Vec<String>> {
        events
            .iter()
            .map(|(pattern, ids)| (pattern.clone(), self.keys(ids)))
            .collect()
    }

    /// The records behind `ids`, each once. What a rule created stands for
    /// the records it was made from.
    fn keys(&self, ids: &[String]) -> Vec<String> {
        let mut known = BTreeSet::new();
        ids.iter()
            .flat_map(|id| {
                let own = self.records.get(id).map(ToString::to_string);
                own.into_iter()
                    .chain(self.made.get(id).into_iter().flatten().cloned())
            })
            .filter(|key| known.insert(key.clone()))
            .collect()
    }

    /// Whether two events of different patterns could have occurred in
    /// either order. The engine compares whole milliseconds and reads the
    /// same one as in order.
    fn order_is_open(&self, matched: &BTreeMap<String, Vec<String>>) -> bool {
        let mut times: Vec<(u64, u64, usize)> = matched
            .values()
            .enumerate()
            .flat_map(|(pattern, ids)| ids.iter().map(move |id| (pattern, id)))
            .filter_map(|(pattern, id)| {
                let (from, until) = *self.times.get(id)?;
                Some((from, until, pattern))
            })
            .collect();
        times.sort_unstable();
        // The latest end so far, and the latest one of any other pattern.
        let (mut first, mut second) = ((0, usize::MAX), 0);
        for (from, until, pattern) in times {
            let other = if first.1 == pattern { second } else { first.0 };
            if from < other {
                return true;
            }
            if first.1 == pattern {
                first.0 = first.0.max(until);
            } else if until > first.0 {
                second = first.0;
                first = (until, pattern);
            } else {
                second = second.max(until);
            }
        }
        false
    }

    /// What `cause:` rules put together. The records name no such cause: a
    /// rule does, so each is a candidate whatever the state of the run.
    fn groups(&self, report: &Report) -> Vec<Value> {
        report
            .incidents()
            .iter()
            .map(|group| {
                let rules: BTreeSet<_> = group
                    .links()
                    .iter()
                    .map(|l| (l.rule(), l.version()))
                    .collect();
                json!({
                    "level": "candidate",
                    "named_causes": group.selected().iter().map(|cause| json!({
                        // Empty for a cause no record was seen of.
                        "records": self.keys(std::slice::from_ref(&cause.id().to_string())),
                        "kind": cause.kind(),
                    })).collect::<Vec<_>>(),
                    "explained": self.keys(group.events()),
                    "rules": rules.iter().map(|(id, v)| named(id, *v)).collect::<Vec<_>>(),
                })
            })
            .collect()
    }
}

/// What a classification reads. It is flat and has no claim of an
/// application, so it does not change with the record contract.
fn described(event: &Event) -> Value {
    let mut out = json!({"kind": kind(event.kind)});
    match &event.target {
        Some(Target::Path(path)) => out["path"] = json!(path),
        Some(Target::Endpoint { host, port }) => {
            out["host"] = json!(host);
            out["port"] = json!(port);
        }
        Some(Target::Tool(_)) | None => {}
    }
    out
}

/// The text of a file of at most [`FILE_LIMIT`] bytes.
pub(crate) fn read_limited(path: &Path, what: &str) -> anyhow::Result<String> {
    let name = path.display();
    let mut text = String::new();
    std::fs::File::open(path)
        .with_context(|| format!("open {what} file {name}"))?
        .take(FILE_LIMIT + 1)
        .read_to_string(&mut text)
        .with_context(|| format!("read {what} file {name}"))?;
    anyhow::ensure!(
        text.len() as u64 <= FILE_LIMIT,
        "{what} file {name} is larger than the limit of {FILE_LIMIT} bytes"
    );
    Ok(text)
}

fn kind(kind: Kind) -> &'static str {
    match kind {
        Kind::ProcessStart => "process_start",
        Kind::FileAccess => "file_access",
        Kind::ConnectAttempt => "connect_attempt",
        Kind::Transfer => "transfer",
        Kind::RunStart => "run_start",
        Kind::RunEnd => "run_end",
        Kind::ToolRequest => "tool_request",
        Kind::Decision => "decision",
        Kind::Gap => "gap",
    }
}

/// One line per match, for reading in a terminal.
#[must_use]
pub fn summary(findings: &Value) -> String {
    use std::fmt::Write as _;
    let list = |value: &Value| value.as_array().cloned().unwrap_or_default();
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    let names = |value: &Value| list(value).iter().map(text).collect::<Vec<_>>().join(", ");
    let mut out = String::new();
    for rule in list(&findings["disabled"]) {
        let _ = writeln!(
            out,
            "rule {} v{}: disabled in its file, not evaluated",
            text(&rule["id"]),
            rule["version"]
        );
    }
    for run in list(&findings["runs"]) {
        let _ = writeln!(
            out,
            "rules over run {}: {} record(s) evaluated, {} of them candidates, {} left out",
            text(&run["run"]),
            run["evaluated"],
            run["candidates"],
            run["left_out"]
        );
        if run["unclassified"] != 0 {
            let _ = writeln!(
                out,
                "  {} record(s) could not be classified",
                run["unclassified"]
            );
        }
        for finding in list(&run["findings"]) {
            let records: Vec<String> = finding["records"]
                .as_object()
                .into_iter()
                .flat_map(|patterns| patterns.values().map(names))
                .filter(|keys| !keys.is_empty())
                .collect();
            let why = match names(&finding["why"]) {
                why if why.is_empty() => why,
                why => format!(" ({why})"),
            };
            let _ = writeln!(
                out,
                "  rule {} v{}: {}{why} {} at process {}  [{}]",
                text(&finding["rule"]),
                finding["version"],
                text(&finding["level"]),
                text(&finding["kind"]),
                finding["process"]["pid"],
                records.join(", ")
            );
        }
        for group in list(&run["groups"]) {
            let causes: Vec<String> = list(&group["named_causes"])
                .iter()
                .map(|cause| format!("{} [{}]", text(&cause["kind"]), names(&cause["records"])))
                .collect();
            let _ = writeln!(
                out,
                "  candidate named by a rule: {} for [{}]",
                causes.join(" or "),
                names(&group["explained"])
            );
        }
        for wait in list(&run["pending"]) {
            let _ = writeln!(
                out,
                "  rule {} v{}: undecided, the run has no end record",
                text(&wait["rule"]),
                wait["version"]
            );
        }
        for rule in list(&run["skipped"]) {
            let _ = writeln!(
                out,
                "  rule {} v{}: SKIPPED at a limit. It may have matched.",
                text(&rule["id"]),
                rule["version"]
            );
        }
        for left in list(&run["excluded"]) {
            let _ = writeln!(
                out,
                "  rule {} v{}: excluded by an exception ({})  [{}]",
                text(&left["rule"]),
                left["version"],
                text(&left["reason"]),
                names(&left["records"])
            );
        }
        for warning in list(&run["warnings"]) {
            let _ = writeln!(out, "  rule warning: {}", text(&warning));
        }
    }
    out
}
