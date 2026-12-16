//! Gap records of separate readers on one boot stay apart.

use pasu_events::{Clock, Kind, Quality, Time};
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

/// `pasu-journal` keys a record by source and identifier, and refuses a
/// different record under a stored key. Its own tests store these two
/// identifiers side by side.
#[test]
fn two_runs_that_lose_records_at_the_same_sequence_do_not_share_an_identifier() {
    let first = reader().lost(1, 3, 100, 130, collected());
    let second = reader().lost(1, 5, 200, 230, collected());
    assert_eq!(first.source, second.source);
    assert_eq!(first.id, "boot-7:gap:100:1");
    assert_eq!(second.id, "boot-7:gap:200:1");
    // The same gap read again is the same record.
    assert_eq!(first, reader().lost(1, 3, 100, 130, collected()));
    for gap in [&first, &second] {
        assert_eq!((gap.kind, gap.quality), (Kind::Gap, Quality::Unknown));
        assert_eq!(gap.scope, None, "a gap is attributed to no run");
        assert_eq!(gap.validate(), Ok(()));
    }
}
