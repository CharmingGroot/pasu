//! Gap records of separate readers stay apart when one journal holds them.

use pasu_events::{Clock, Kind, Quality, Time};
use pasu_journal::{Journal, Record, Write};
use pasu_observe::{Host, Observer};

fn collected() -> Time {
    Time {
        clock: Clock::Unix,
        ns: 1_800_000_000_000_000_000,
        precision_ns: 1_000,
    }
}

/// A reader on one boot. Every reader numbers its records from zero.
fn reader() -> Observer {
    Observer::new(
        "test.kernel",
        Host {
            host: "machine-1".into(),
            boot: "boot-7".into(),
        },
    )
}

#[test]
fn two_runs_that_lose_records_at_the_same_sequence_are_both_kept() {
    let first = reader().lost(1, 3, 100, 130, collected());
    let second = reader().lost(1, 5, 200, 230, collected());
    assert_ne!(first.id, second.id, "the interval tells the runs apart");
    // The same gap read again is the same record.
    assert_eq!(first, reader().lost(1, 3, 100, 130, collected()));
    for gap in [&first, &second] {
        assert_eq!((gap.kind, gap.quality), (Kind::Gap, Quality::Unknown));
        assert_eq!(gap.scope, None, "a gap is attributed to no run");
    }

    let dir = tempfile::tempdir().unwrap();
    let mut journal = Journal::open(dir.path().join("journal.db"), 100).unwrap();
    assert!(matches!(journal.append(&first), Ok(Write::Stored(_))));
    assert!(matches!(journal.append(&second), Ok(Write::Stored(_))));
    // Sent again, a gap is a duplicate. A different gap under a stored
    // identifier is refused, not merged.
    assert!(matches!(journal.append(&first), Ok(Write::Duplicate(_))));
    let mut altered = first.clone();
    altered.evidence = "lost:4".into();
    assert!(journal.append(&altered).is_err());

    let stored: Vec<_> = journal
        .replay(10)
        .unwrap()
        .records
        .into_iter()
        .map(|(_, record)| match record {
            Record::Observation(event) => event.evidence.clone(),
            Record::Legacy(_) => panic!("unexpected legacy record"),
        })
        .collect();
    assert_eq!(stored, ["lost:3", "lost:5"]);
}
