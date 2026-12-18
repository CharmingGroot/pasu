//! The attribution controls, scored against this crate.
//!
//! The analysis receives the records of `SPEC/controls/inputs`. The answer
//! keys are read by the scorer only.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use pasu_correlation::{analyze, Analysis, CauseLevel, Level, Limits, Note, Trust};
use pasu_events::Event;
use serde_json::Value;

include!("../../../SPEC/controls/scorer.rs");

const TRUST: Trust<'static> = Trust {
    launchers: &["pasu.run"],
    brokers: &["pasu.broker"],
    hosts: &[],
    authorizers: &[],
};

fn run(records: &[Event]) -> Analysis {
    analyze(records, TRUST, Limits::default())
}

/// The findings of an analysis in the form the scorer reads.
fn findings(records: &[Event]) -> Findings {
    let mut findings = Findings::new();
    for incident in run(records).incidents {
        for cause in incident.causes {
            let membership = incident
                .memberships
                .iter()
                .find(|m| m.record == cause.action)
                .expect("every action has a membership");
            let run_level = match membership.level {
                Level::Confirmed => "confirmed",
                Level::Candidate => "candidate",
                Level::Unknown => "unknown",
            };
            let cause_level = match cause.level {
                CauseLevel::Confirmed => "confirmed",
                CauseLevel::Candidate => "candidate",
                CauseLevel::Unknown => "unknown",
                CauseLevel::None => "none",
            };
            let calls = cause.calls.iter().map(ToString::to_string).collect();
            findings.insert(
                cause.action.to_string(),
                Finding {
                    run: (run_level.into(), Some(incident.run.clone())),
                    cause: (cause_level.into(), calls),
                },
            );
        }
    }
    findings
}

#[test]
fn runs_are_confirmed_and_no_call_is_misattributed() {
    for control in controls() {
        assert_eq!(
            findings(&control.records),
            expected(&control.answers),
            "{}",
            control.name
        );
    }
    assert_eq!(
        total(findings),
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
fn the_result_does_not_depend_on_order_duplicates_or_paging() {
    for control in controls() {
        let whole = run(&control.records);
        let mut reversed = control.records.clone();
        reversed.reverse();
        assert_eq!(run(&reversed), whole, "{} reversed", control.name);

        let mut doubled = control.records.clone();
        doubled.extend(control.records.iter().cloned());
        assert_eq!(run(&doubled), whole, "{} duplicated", control.name);

        // Pages that overlap, delivered back to front.
        let mut paged = Vec::new();
        for page in control.records.chunks(3).rev() {
            paged.extend(page.iter().cloned());
            paged.extend(page.iter().take(1).cloned());
        }
        assert_eq!(run(&paged), whole, "{} paged", control.name);
    }
}

#[test]
fn every_relation_names_its_evidence_and_the_rules() {
    for control in controls() {
        let analysis = run(&control.records);
        assert_eq!(analysis.rules, pasu_correlation::LEGACY_RULES);
        let known: BTreeSet<String> = control
            .records
            .iter()
            .map(|e| format!("{}/{}", e.source, e.id))
            .collect();
        for incident in &analysis.incidents {
            for cause in &incident.causes {
                assert!(known.contains(&cause.action.to_string()));
                assert_eq!(cause.calls.is_empty(), cause.evidence.is_empty());
                for record in &cause.evidence {
                    assert!(known.contains(&record.to_string()), "{}", control.name);
                }
                // A call is a candidate or it is excluded, never both.
                for excluded in &cause.excluded {
                    assert!(!cause.calls.contains(&excluded.call), "{}", control.name);
                }
            }
            for reference in &incident.references {
                assert!(!reference.requests.is_empty());
            }
        }
    }
}

fn control(name: &str) -> Control {
    controls()
        .into_iter()
        .find(|c| c.name == format!("{name}.json"))
        .expect(name)
}

#[test]
fn a_call_identifier_in_two_runs_attaches_decisions_to_neither() {
    let analysis = run(&control("call-identifier-reused-across-runs").records);
    assert!(analysis
        .notes
        .contains(&Note::AmbiguousCall("call_x".into())));
    for incident in &analysis.incidents {
        assert!(incident.references.iter().all(|r| r.decisions.is_empty()));
        // Each run keeps its own call and rules out the other run's.
        let cause = &incident.causes[0];
        assert_eq!(cause.calls.len(), 1);
        assert_eq!(cause.calls[0].run, incident.run);
        assert_eq!(cause.excluded.len(), 1);
    }
}

#[test]
fn an_approval_with_no_action_produces_a_reference_and_no_cause() {
    let analysis = run(&control("approved-and-not-executed").records);
    let incident = &analysis.incidents[0];
    assert!(incident.causes.is_empty());
    assert_eq!(incident.references.len(), 1);
    assert_eq!(incident.references[0].decisions.len(), 1);
    assert!(analysis.complete());
}

#[test]
fn what_limits_a_result_is_reported() {
    let gap = run(&control("gap-over-the-action").records);
    assert!(!gap.complete() && !gap.incidents[0].complete);
    let open = run(&control("run-without-an-end-record").records);
    assert_eq!(open.notes, [Note::OpenRun("run-1".into())]);
    let forged = run(&control("forged-application-run").records);
    assert!(forged.notes.contains(&Note::UnrecordedRun("run-9".into())));

    // Past the limit, the result says so and no incident is complete.
    let records = control("positive-two-runs-one-destination").records;
    let cut = analyze(&records, TRUST, Limits { records: 5 });
    assert!(cut.notes.contains(&Note::Truncated {
        read: 5,
        left_out: records.len() - 5
    }));
    assert!(!cut.complete());
    assert!(cut.incidents.iter().all(|incident| !incident.complete));
}

#[test]
fn two_records_under_one_identity_are_both_set_aside() {
    let mut records = control("positive-two-runs-one-destination").records;
    let mut forged = records.last().unwrap().clone();
    forged.evidence = "another".into();
    let key = pasu_correlation::Key::of(&forged);
    records.push(forged);
    let analysis = run(&records);
    assert_eq!(analysis.notes, [Note::Conflict(key.clone())]);
    let actions: Vec<_> = analysis
        .incidents
        .iter()
        .flat_map(|incident| &incident.causes)
        .map(|cause| &cause.action)
        .collect();
    assert!(!actions.contains(&&key));
}

#[test]
fn an_untrusted_source_defines_no_lifetime() {
    let records = control("positive-dedicated-workers").records;
    // Without a trusted broker the worker records are an application's
    // claim: nothing is confirmed for a call.
    let analysis = analyze(
        &records,
        Trust {
            launchers: &["pasu.run"],
            brokers: &[],
            ..Trust::default()
        },
        Limits::default(),
    );
    let confirmed = analysis
        .incidents
        .iter()
        .flat_map(|incident| &incident.causes)
        .filter(|cause| cause.level == CauseLevel::Confirmed)
        .count();
    assert_eq!(confirmed, 0);
    // And with no trusted launcher there is no run at all.
    let nothing = analyze(&records, Trust::default(), Limits::default());
    assert!(nothing.incidents.is_empty());
    assert_eq!(nothing.unattributed.len(), 4);
}

#[test]
fn a_reused_pid_gives_each_run_its_own_process_and_edge() {
    use pasu_correlation::Edge;
    let analysis = run(&control("process-identifier-reused").records);
    let graphs: Vec<_> = analysis.incidents.iter().map(|i| &i.graph).collect();
    assert_eq!(graphs.len(), 2);
    for graph in &graphs {
        assert_eq!(graph.processes.len(), 1);
        assert_eq!(graph.processes[0].pid, 700);
        assert!(matches!(
            graph.edges.as_slice(),
            [Edge::Connected { process, .. }] if *process == graph.processes[0]
        ));
    }
    assert_ne!(graphs[0].processes[0], graphs[1].processes[0]);
}

#[test]
fn a_run_identifier_recorded_twice_names_no_run() {
    let mut records = control("positive-two-runs-one-destination").records;
    for record in &mut records {
        if record.source == "pasu.run" {
            record.claimed_run = Some("same".into());
        }
    }
    let analysis = run(&records);
    assert!(analysis.notes.contains(&Note::AmbiguousRun("same".into())));
    assert!(analysis.incidents.is_empty());
    assert_eq!(
        analysis.unattributed.len(),
        4,
        "host records stay unattributed"
    );
}

fn confirmed_causes(analysis: &Analysis) -> usize {
    analysis
        .incidents
        .iter()
        .flat_map(|incident| &incident.causes)
        .filter(|cause| cause.level == CauseLevel::Confirmed)
        .count()
}

fn membership_of(analysis: &Analysis, kind: pasu_events::Kind, records: &[Event]) -> Level {
    let id = &records.iter().find(|e| e.kind == kind).unwrap().id;
    analysis
        .incidents
        .iter()
        .flat_map(|incident| &incident.memberships)
        .find(|membership| &membership.record.id == id)
        .map_or(Level::Unknown, |membership| membership.level)
}

/// The connection is observed over [start, start + precision). Records were
/// lost over [3000, 4000).
fn connection_over(start: u64, precision: u64) -> (Analysis, Vec<Event>) {
    let mut records = control("gap-over-the-action").records;
    let action = records
        .iter_mut()
        .find(|e| e.kind == pasu_events::Kind::ConnectAttempt)
        .unwrap();
    action.occurred.ns = start;
    action.occurred.precision_ns = precision;
    action.validate().unwrap();
    (run(&records), records)
}

/// A loss that covers any part of what an observation spans lowers it. The
/// start of the observation alone does not decide.
#[test]
fn a_gap_over_part_of_an_observation_lowers_it() {
    use pasu_events::Kind::ConnectAttempt;
    for (start, precision) in [(2999, 2), (2000, 1001), (3999, 5), (2500, 5000)] {
        let (analysis, records) = connection_over(start, precision);
        assert_eq!(
            membership_of(&analysis, ConnectAttempt, &records),
            Level::Candidate,
            "[{start}, {})",
            start + precision
        );
        assert!(!analysis.incidents[0].complete);
    }
}

/// Half-open intervals that only meet share no instant.
#[test]
fn an_observation_that_only_touches_a_gap_stays_confirmed() {
    use pasu_events::Kind::ConnectAttempt;
    for (start, precision) in [(2999, 1), (2000, 1000), (4000, 1), (4000, 500)] {
        let (analysis, records) = connection_over(start, precision);
        assert_eq!(
            membership_of(&analysis, ConnectAttempt, &records),
            Level::Confirmed,
            "[{start}, {})",
            start + precision
        );
    }
}

fn workers_with(change: impl Fn(&mut Event)) -> Analysis {
    let mut records = control("positive-dedicated-workers").records;
    for record in &mut records {
        change(record);
        record.validate().unwrap();
    }
    run(&records)
}

fn is_launcher(event: &Event) -> bool {
    event.source == "pasu.run"
}

#[test]
fn the_unchanged_worker_control_confirms_both_calls() {
    let analysis = workers_with(|_| {});
    assert_eq!(confirmed_causes(&analysis), 2);
    assert!(analysis.notes.is_empty(), "{:?}", analysis.notes);
}

/// A worker that outlives the run it names contradicts the launcher. Neither
/// its call nor its run is confirmed for what happened inside it.
#[test]
fn a_worker_that_ends_after_its_run_confirms_nothing() {
    for end in [2500, 3000, 3999] {
        let analysis = workers_with(|event| {
            if is_launcher(event) && event.kind == pasu_events::Kind::RunEnd {
                event.occurred.ns = end;
            }
        });
        assert_eq!(confirmed_causes(&analysis), 0, "run ends at {end}");
        let confirmed_members = analysis
            .incidents
            .iter()
            .flat_map(|incident| &incident.memberships)
            .filter(|membership| membership.level == Level::Confirmed)
            .count();
        assert_eq!(confirmed_members, 0, "run ends at {end}");
        let unusable = analysis
            .notes
            .iter()
            .filter(|note| matches!(note, Note::UnusableLifetime(_)))
            .count();
        assert_eq!(unusable, 2, "{:?}", analysis.notes);
    }
    // Ending exactly when the run does is inside it.
    let analysis = workers_with(|event| {
        if is_launcher(event) && event.kind == pasu_events::Kind::RunEnd {
            event.occurred.ns = 4000;
        }
    });
    assert_eq!(confirmed_causes(&analysis), 2);
}

#[test]
fn a_worker_that_starts_before_its_run_confirms_nothing() {
    let analysis = workers_with(|event| {
        if is_launcher(event) && event.kind == pasu_events::Kind::RunStart {
            event.occurred.ns = 3050;
        }
    });
    assert_eq!(confirmed_causes(&analysis), 0);
}

/// Boot time does not compare across boots, and a host is a host.
#[test]
fn a_worker_on_another_boot_or_host_confirms_nothing() {
    for field in ["boot", "host"] {
        let analysis = workers_with(|event| {
            if is_launcher(event) {
                let scope = event.scope.as_mut().unwrap();
                match field {
                    "boot" => scope.boot = "other-boot".into(),
                    _ => scope.host = "other-host".into(),
                }
            }
        });
        assert_eq!(confirmed_causes(&analysis), 0, "{field}");
    }
}

/// A broker puts each worker in its own cgroup beside the launcher's. The
/// cgroup of a worker is therefore never the run's, and that is no conflict.
#[test]
fn workers_in_sibling_cgroups_are_confirmed() {
    let analysis = workers_with(|event| {
        if !is_launcher(event) {
            if let Some(scope) = event.scope.as_mut() {
                scope.cgroup += 10_000;
                scope.generation += 7;
            }
        }
    });
    assert_eq!(confirmed_causes(&analysis), 2);
}

/// A run with no end record bounds nothing. The worker is no contradiction,
/// and it is not proof either.
#[test]
fn a_worker_of_a_run_without_an_end_is_a_candidate() {
    let mut records = control("positive-dedicated-workers").records;
    records.retain(|e| !(is_launcher(e) && e.kind == pasu_events::Kind::RunEnd));
    let analysis = run(&records);
    assert_eq!(confirmed_causes(&analysis), 0);
    let candidates: Vec<_> = analysis
        .incidents
        .iter()
        .flat_map(|incident| &incident.causes)
        .filter(|cause| cause.level == CauseLevel::Candidate)
        .collect();
    assert_eq!(candidates.len(), 2);
    // Each still names only the call of its own worker.
    for cause in candidates {
        assert_eq!(cause.calls.len(), 1);
    }
}
