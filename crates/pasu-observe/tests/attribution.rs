//! Two sandboxes run at once on one host. Every record carries the run it
//! really belongs to, and the result is compared with that answer sheet.

use pasu_events::{
    attribute, Attribution, Clock, Event, Kind, Process, Quality, Run, Target, Time,
};
use pasu_observe::{Action, Error, Host, Lifetimes, Observer, Raw};

const CGROUP_A: u64 = 41;
const CGROUP_B: u64 = 42;

fn collected() -> Time {
    Time {
        clock: Clock::Unix,
        ns: 1_800_000_000_000_000_000,
        precision_ns: 1_000,
    }
}

fn observer() -> Observer {
    Observer::new(
        "test.kernel",
        Host {
            host: "machine-1".into(),
            boot: "boot-7".into(),
        },
    )
}

fn raw(sequence: u64, action: Action, cgroup: u64, pid: u32, start: u64, at_ns: u64) -> Raw {
    Raw {
        sequence,
        action,
        cgroup,
        pid,
        process_start_ns: Some(start),
        parent: None,
        target: None,
        at_ns,
        complete: true,
    }
}

/// What the answer sheet expects for one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    Confirmed(&'static str),
    Candidate(&'static str),
    Unknown,
}

struct Scenario {
    lifetimes: Lifetimes,
    runs: Vec<Run>,
    records: Vec<(Raw, Expect)>,
}

/// Run a: cgroup 41, 1000..2000. Run b: cgroup 42, 1500.., never ends.
/// Run c: cgroup 41 again, 3000..4000, reusing a's cgroup id and a's pid.
fn scenario() -> Scenario {
    let observer = observer();
    let mut lifetimes = Lifetimes::default();
    let mut runs = Vec::new();

    let a = lifetimes.open(CGROUP_A, 1000).unwrap();
    let b = lifetimes.open(CGROUP_B, 1500).unwrap();
    lifetimes.close(CGROUP_A, a, 2000).unwrap();
    let c = lifetimes.open(CGROUP_A, 3000).unwrap();
    lifetimes.close(CGROUP_A, c, 4000).unwrap();

    let start = |run, cgroup, generation| observer.run_start(run, cgroup, generation, collected());
    let end =
        |run, cgroup, generation, at| observer.run_end(run, cgroup, generation, at, collected());
    runs.push(
        Run::from_launcher(&start("a", CGROUP_A, a), Some(&end("a", CGROUP_A, a, 2000))).unwrap(),
    );
    runs.push(Run::from_launcher(&start("b", CGROUP_B, b), None).unwrap());
    runs.push(
        Run::from_launcher(&start("c", CGROUP_A, c), Some(&end("c", CGROUP_A, c, 4000))).unwrap(),
    );

    use Action::{Connect, Exec, FileAccess};
    use Expect::{Candidate, Confirmed, Unknown};
    let mut partial = raw(9, FileAccess, CGROUP_A, 700, 1001, 1700);
    partial.complete = false;
    let mut untracked = raw(10, Connect, CGROUP_A, 700, 1001, 1800);
    untracked.process_start_ns = None;
    let records = vec![
        (raw(1, Exec, CGROUP_A, 700, 1001, 1001), Confirmed("a")),
        (raw(2, Exec, CGROUP_B, 800, 1501, 1501), Candidate("b")),
        // Both runs contact the same destination at the same moment.
        (raw(3, Connect, CGROUP_A, 700, 1001, 1600), Confirmed("a")),
        (raw(4, Connect, CGROUP_B, 800, 1501, 1600), Candidate("b")),
        // The last instant of a, and the first instant after it.
        (raw(5, Connect, CGROUP_A, 700, 1001, 1999), Confirmed("a")),
        (raw(6, Connect, CGROUP_A, 700, 1001, 2000), Unknown),
        // Between a and c the cgroup id belongs to no run.
        (raw(7, Connect, CGROUP_A, 700, 1001, 2500), Unknown),
        // c reuses a's cgroup id and pid. The process start time differs.
        (raw(8, Exec, CGROUP_A, 700, 3001, 3001), Confirmed("c")),
        (partial, Candidate("a")),
        (untracked, Candidate("a")),
        // Before any lifetime, and in a cgroup no launcher registered.
        (raw(11, Exec, CGROUP_A, 5, 900, 900), Unknown),
        (raw(12, Connect, 99, 6, 1200, 1600), Unknown),
        // A start time after the action cannot be this process.
        (raw(13, Connect, CGROUP_B, 800, 9000, 1700), Candidate("b")),
    ];
    Scenario {
        lifetimes,
        runs,
        records,
    }
}

fn outcome(event: &Event, runs: &[Run]) -> Expect {
    let leak = |id: &str| -> &'static str {
        match id {
            "a" => "a",
            "b" => "b",
            "c" => "c",
            other => panic!("unexpected run {other}"),
        }
    };
    match attribute(event, runs) {
        Attribution::Confirmed(id) => Expect::Confirmed(leak(id)),
        Attribution::Candidate(id) => Expect::Candidate(leak(id)),
        Attribution::Unknown => Expect::Unknown,
    }
}

#[test]
fn every_record_matches_the_answer_sheet_in_any_arrival_order() {
    let observer = observer();
    let Scenario {
        lifetimes,
        runs,
        records,
    } = scenario();

    // Records reach the host late and out of order. Reverse order is the
    // worst case for a decoder that trusts arrival.
    let mut wrong = 0;
    let mut unattributed = 0;
    for (raw, expected) in records.iter().rev() {
        let event = observer.observe(raw, &lifetimes, collected());
        event.validate().unwrap();
        let actual = outcome(&event, &runs);
        if actual == Expect::Unknown {
            unattributed += 1;
        }
        if actual != *expected {
            wrong += 1;
            eprintln!(
                "sequence {}: expected {expected:?}, got {actual:?}",
                raw.sequence
            );
        }
    }
    assert_eq!(wrong, 0, "cross-run or missed assignments");
    assert_eq!(unattributed, 4);
}

#[test]
fn a_reused_pid_in_a_reused_cgroup_is_a_different_process() {
    let observer = observer();
    let Scenario { lifetimes, .. } = scenario();
    let first = observer.observe(
        &raw(1, Action::Exec, CGROUP_A, 700, 1001, 1001),
        &lifetimes,
        collected(),
    );
    let reused = observer.observe(
        &raw(8, Action::Exec, CGROUP_A, 700, 3001, 3001),
        &lifetimes,
        collected(),
    );

    assert_ne!(first.process_key(), reused.process_key());
    assert_ne!(first.scope, reused.scope);
    assert_ne!(first.id, reused.id);
}

#[test]
fn a_record_outside_every_lifetime_names_no_cgroup() {
    let observer = observer();
    let Scenario { lifetimes, .. } = scenario();
    let event = observer.observe(
        &raw(7, Action::Connect, CGROUP_A, 700, 1001, 2500),
        &lifetimes,
        collected(),
    );

    assert_eq!(event.quality, Quality::Unknown);
    assert!(event.scope.is_none());
    assert!(event.process.is_none());
    event.validate().unwrap();
}

#[test]
fn a_record_keeps_its_parent_and_target_only_when_they_are_plausible() {
    let observer = observer();
    let Scenario { lifetimes, .. } = scenario();
    let parent = |start_ns| Some(Process { pid: 650, start_ns });
    let mut exec = raw(1, Action::Exec, CGROUP_A, 700, 1001, 1001);
    exec.parent = parent(1000);
    exec.target = Some(Target::Path("/usr/bin/curl".into()));
    let event = observer.observe(&exec, &lifetimes, collected());
    assert_eq!(event.parent, parent(1000));
    assert_eq!(event.target, exec.target);
    assert_eq!(event.quality, Quality::Observed);

    exec.parent = parent(5000);
    let event = observer.observe(&exec, &lifetimes, collected());
    assert_eq!(event.parent, None, "a parent cannot start after its child");

    exec.target = Some(Target::Path("bad\npath".into()));
    let event = observer.observe(&exec, &lifetimes, collected());
    event.validate().unwrap();
    assert_eq!(event.target, None);
    assert_eq!(event.quality, Quality::Partial);

    // Outside every lifetime the target stays, the process identity does not.
    let mut stray = raw(7, Action::Connect, CGROUP_A, 700, 1001, 2500);
    stray.parent = parent(1000);
    stray.target = Some(Target::Endpoint {
        host: "203.0.113.9".into(),
        port: 443,
    });
    let event = observer.observe(&stray, &lifetimes, collected());
    event.validate().unwrap();
    assert_eq!(event.parent, None);
    assert!(event.scope.is_none());
}

#[test]
fn lifetimes_of_one_cgroup_cannot_overlap() {
    let mut lifetimes = Lifetimes::default();
    let first = lifetimes.open(CGROUP_A, 1000).unwrap();

    assert_eq!(lifetimes.open(CGROUP_A, 1500), Err(Error::Overlap));
    assert_eq!(
        lifetimes.close(CGROUP_A, first, 1000),
        Err(Error::EndsBeforeStart)
    );
    assert_eq!(lifetimes.close(CGROUP_A, 77, 1200), Err(Error::NotOpen));
    lifetimes.close(CGROUP_A, first, 2000).unwrap();
    assert_eq!(lifetimes.close(CGROUP_A, first, 2100), Err(Error::NotOpen));
    assert_eq!(lifetimes.open(CGROUP_A, 1999), Err(Error::Overlap));
    assert_eq!(lifetimes.open(CGROUP_A, 2000), Ok(2000));
    assert_eq!(lifetimes.generation(CGROUP_A, 1999), Some(first));
    assert_eq!(lifetimes.generation(CGROUP_A, 2000), Some(2000));
}

#[test]
fn lost_records_become_a_gap_that_no_run_can_claim() {
    let observer = observer();
    let Scenario { runs, .. } = scenario();
    let gap = observer.lost(3, 17, 1600, 1650, collected());

    gap.validate().unwrap();
    assert_eq!(gap.kind, Kind::Gap);
    assert_eq!(gap.evidence, "lost:17");
    assert_eq!((gap.occurred.ns, gap.occurred.precision_ns), (1600, 50));
    assert_eq!(attribute(&gap, &runs), Attribution::Unknown);
}

#[test]
fn launcher_records_form_a_run_and_reject_a_mismatched_end() {
    let observer = observer();
    let start = observer.run_start("a", CGROUP_A, 1000, collected());
    let end = observer.run_end("a", CGROUP_A, 1000, 2000, collected());
    let run = Run::from_launcher(&start, Some(&end)).unwrap();

    assert_eq!((run.start_ns, run.end_ns), (1000, Some(2000)));
    let other = observer.run_end("a", CGROUP_B, 1000, 2000, collected());
    assert!(Run::from_launcher(&start, Some(&other)).is_err());
    let renamed = observer.run_end("b", CGROUP_A, 1000, 2000, collected());
    assert!(Run::from_launcher(&start, Some(&renamed)).is_err());
}
