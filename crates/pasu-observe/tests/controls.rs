//! Attribution controls: synthetic inputs with separate answer keys.
//!
//! An analysis receives the records of `SPEC/controls/inputs` and nothing
//! else. The answer keys in `SPEC/controls/answers` are read by the scorer
//! only. Two analyses are scored here: the rules of the specification, which
//! must pass, and one that picks the nearest approval in time, which must not.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use pasu_events::{attribute, Attribution, Clock, Event, Kind, Run, TOOL_CALL};
use serde_json::Value;

include!("../../../SPEC/controls/scorer.rs");

const LAUNCHER: &str = "pasu.run";
const BROKER: &str = "pasu.broker";
const KERNEL: &str = "pasu.ebpf";

fn key(event: &Event) -> String {
    format!("{}/{}", event.source, event.id)
}

fn is_action(event: &Event) -> bool {
    event.source == KERNEL && matches!(event.kind, Kind::FileAccess | Kind::ConnectAttempt)
}

/// Lifetimes recorded by `source`, with the start record of each.
fn lifetimes<'a>(records: &'a [Event], source: &str) -> Vec<(Run, &'a Event)> {
    records
        .iter()
        .filter(|e| e.source == source && e.kind == Kind::RunStart)
        .filter_map(|start| {
            let end = records
                .iter()
                .find(|e| e.source == source && e.kind == Kind::RunEnd && e.scope == start.scope);
            Run::from_launcher(start, end).ok().map(|run| (run, start))
        })
        .collect()
}

fn level(attribution: Attribution<'_>) -> (String, Option<String>) {
    match attribution {
        Attribution::Confirmed(run) => ("confirmed".into(), Some(run.into())),
        Attribution::Candidate(run) => ("candidate".into(), Some(run.into())),
        Attribution::Unknown => ("unknown".into(), None),
    }
}

/// The rules of `SPEC/observation.md`, written as plainly as possible. It is
/// the expected behavior, not the implementation: a correlation package must
/// produce the same findings.
fn by_the_specification(records: &[Event]) -> Findings {
    let runs: Vec<Run> = lifetimes(records, LAUNCHER)
        .into_iter()
        .map(|(run, _)| run)
        .collect();
    // A worker lifetime is named by the run and the call the broker recorded.
    let workers: Vec<(Run, String)> = lifetimes(records, BROKER)
        .into_iter()
        .filter_map(|(mut worker, start)| {
            let call = start.cause.as_ref().filter(|c| c.source == TOOL_CALL)?;
            let parent = worker.id.clone();
            worker.id = format!("{parent}/{}", call.id);
            runs.iter()
                .any(|r| r.id == parent)
                .then_some((worker, parent))
        })
        .collect();
    let worker_runs: Vec<Run> = workers.iter().map(|(run, _)| run.clone()).collect();
    let gaps: Vec<&Event> = records.iter().filter(|e| e.kind == Kind::Gap).collect();

    let mut findings = Findings::new();
    for action in records.iter().filter(|e| is_action(e)) {
        let lost_nearby = gaps.iter().any(|gap| {
            gap.source == action.source
                && gap.occurred.clock == Clock::Boot
                && gap.occurred.ns <= action.occurred.ns
                && action.occurred.ns < gap.occurred.ns + gap.occurred.precision_ns
        });
        let lower = |found: (String, Option<String>)| match found {
            (l, run) if l == "confirmed" && lost_nearby => ("candidate".to_string(), run),
            other => other,
        };
        let finding = if let Attribution::Confirmed(worker) = attribute(action, &worker_runs) {
            let parent = &workers.iter().find(|(run, _)| run.id == worker).unwrap().1;
            if lost_nearby {
                Finding {
                    run: ("candidate".into(), Some(parent.clone())),
                    cause: ("candidate".into(), vec![worker.to_string()]),
                }
            } else {
                Finding {
                    run: ("confirmed".into(), Some(parent.clone())),
                    cause: ("confirmed".into(), vec![worker.to_string()]),
                }
            }
        } else {
            let run = lower(level(attribute(action, &runs)));
            let cause = match &run.1 {
                None => ("unknown".to_string(), Vec::new()),
                Some(id) => {
                    // Every call the application claimed for this run. Time
                    // and order are not consulted.
                    let calls: BTreeSet<String> = records
                        .iter()
                        .filter(|e| e.kind == Kind::ToolRequest)
                        .filter(|e| e.claimed_run.as_deref() == Some(id))
                        .filter_map(|e| e.cause.as_ref())
                        .filter(|c| c.source == TOOL_CALL)
                        .map(|c| format!("{id}/{}", c.id))
                        .collect();
                    let level = if calls.is_empty() {
                        "none"
                    } else {
                        "candidate"
                    };
                    (level.to_string(), calls.into_iter().collect())
                }
            };
            Finding { run, cause }
        };
        findings.insert(key(action), finding);
    }
    findings
}

/// The defect the controls exist to catch: the approval nearest in time is
/// named the cause, comparing timestamps as plain numbers.
fn by_nearest_approval(records: &[Event]) -> Findings {
    let mut findings = by_the_specification(records);
    for action in records.iter().filter(|e| is_action(e)) {
        let nearest = records
            .iter()
            .filter(|e| e.kind == Kind::ToolRequest)
            .filter_map(|e| Some((e, e.cause.as_ref()?, e.claimed_run.as_ref()?)))
            .min_by_key(|(e, _, _)| e.occurred.ns.abs_diff(action.occurred.ns));
        if let (Some((_, call, run)), Some(finding)) = (nearest, findings.get_mut(&key(action))) {
            finding.cause = ("confirmed".into(), vec![format!("{run}/{}", call.id)]);
        }
    }
    findings
}

#[test]
fn the_rules_of_the_specification_confirm_runs_and_misattribute_no_call() {
    for control in controls() {
        let findings = by_the_specification(&control.records);
        assert_eq!(findings, expected(&control.answers), "{}", control.name);
    }
    let score = total(by_the_specification);
    // Counted apart: how many memberships are confirmed, and how many calls
    // are wrongly confirmed. A score of zero on both would also be "safe".
    assert_eq!(
        score,
        Score {
            run_true_positives: 11,
            run_misattributions: 0,
            call_misattributions: 0,
            missed_candidates: 0,
            unexpected: 0,
        }
    );
}

#[test]
fn naming_the_nearest_approval_is_caught() {
    let score = total(by_nearest_approval);
    assert!(score.call_misattributions > 0, "{score:?}");
    assert!(score.unexpected > 0, "{score:?}");
    // Run membership does not depend on the defect.
    assert_eq!(
        (score.run_true_positives, score.run_misattributions),
        (11, 0)
    );

    // The shared worker alone is enough: one of its two answer keys always
    // contradicts whichever call was picked.
    let shared = controls()
        .into_iter()
        .find(|c| c.name == "shared-worker.json")
        .unwrap();
    let one = score_of(&shared, by_nearest_approval);
    assert_eq!(one.call_misattributions, 2, "{one:?}");
}

fn score_of(control: &Control, analysis: fn(&[Event]) -> Findings) -> Score {
    score(control, &analysis(&control.records))
}

#[test]
fn findings_do_not_depend_on_the_order_of_delivery() {
    for control in controls() {
        let mut reversed = control.records.clone();
        reversed.reverse();
        assert_eq!(
            by_the_specification(&reversed),
            by_the_specification(&control.records),
            "{}",
            control.name
        );
    }
}
