//! Anchors: a point of the chain kept elsewhere and compared later.

use pasu_events::Event;
use pasu_journal::{Anchor, AnchorError, Anchoring, Finding, Journal, Reader};
use tempfile::tempdir;

fn event(id: &str) -> Event {
    let mut e = Event::decode(
        r#"{"version":1,"source":"audit","id":"one","evidence":"ref:1",
      "occurred":{"clock":"unix","ns":1,"precision_ns":1},
      "collected":{"clock":"unix","ns":2,"precision_ns":1},
      "quality":"observed","kind":"decision","verdict":"deny"}"#,
    )
    .unwrap();
    e.id = id.to_owned();
    e
}

fn append(path: &std::path::Path, limit: u32, ids: std::ops::RangeInclusive<u32>) {
    let mut j = Journal::open(path, limit).unwrap();
    for n in ids {
        j.append(&event(&n.to_string())).unwrap();
    }
}

fn anchor_of(path: &std::path::Path) -> Anchor {
    Reader::open(path)
        .unwrap()
        .verify()
        .unwrap()
        .anchor()
        .unwrap()
}

fn against(path: &std::path::Path, anchor: &Anchor) -> Anchoring {
    Reader::open(path)
        .unwrap()
        .verify_against(anchor)
        .unwrap()
        .1
}

fn tamper(path: &std::path::Path, sql: &str) {
    sqlite::open(path).unwrap().execute(sql).unwrap();
}

#[test]
fn the_text_form_is_canonical_and_strict() {
    let d = tempdir().unwrap();
    let path = d.path().join("log.db");
    append(&path, 100, 1..=3);
    let anchor = anchor_of(&path);
    let text = anchor.encode();
    assert_eq!(Anchor::parse(&text), Ok(anchor.clone()));
    assert!(
        text.starts_with("pasu-anchor v1\nmedium journal\ndomain pasu-journal-chain-v1\nstore ")
    );
    assert_eq!(text.lines().count(), 9);
    assert_eq!(
        (anchor.origin_seq, anchor.last_seq, anchor.unchained),
        (0, 3, 0)
    );

    let line = |name: &str| {
        text.lines()
            .find(|l| l.starts_with(name))
            .unwrap()
            .to_string()
    };
    let with = |from: &str, to: &str| text.replacen(from, to, 1);
    let cases: Vec<(String, AnchorError)> = vec![
        (
            with("pasu-anchor v1", "pasu-anchor v2"),
            AnchorError::Version,
        ),
        (text.trim_end().to_string(), AnchorError::Encoding),
        (format!("{text}\n"), AnchorError::Encoding),
        (text.replace('\n', "\r\n"), AnchorError::Encoding),
        (
            format!("{text}{}\n", line("head")),
            AnchorError::Field("end"),
        ),
        (
            with(&format!("{}\n", line("domain")), ""),
            AnchorError::Field("domain"),
        ),
        (
            with(
                &line("store"),
                &format!("{}\n{}", line("store"), line("store")),
            ),
            AnchorError::Field("origin-seq"),
        ),
        (
            with("last-seq 3", "last-seq 03"),
            AnchorError::Value("last-seq"),
        ),
        (
            with("last-seq 3", "last-seq +3"),
            AnchorError::Value("last-seq"),
        ),
        (
            with("last-seq 3", "last-seq 9223372036854775808"),
            AnchorError::Value("last-seq"),
        ),
        (
            with("origin-seq 0", "origin-seq 4"),
            AnchorError::Value("last-seq"),
        ),
        (
            with(
                &line("head"),
                &line("head").to_uppercase().replace("HEAD", "head"),
            ),
            AnchorError::Value("head"),
        ),
        (
            with(&line("store"), "store abc"),
            AnchorError::Value("store"),
        ),
        (
            with("medium journal", "medium Journal"),
            AnchorError::Value("medium"),
        ),
        ("x".repeat(2000), AnchorError::Encoding),
    ];
    for (changed, expected) in cases {
        assert_eq!(Anchor::parse(&changed), Err(expected), "{changed:?}");
    }
}

#[test]
fn records_added_after_an_anchor_are_local_only() {
    let d = tempdir().unwrap();
    let path = d.path().join("log.db");
    append(&path, 100, 1..=5);
    let anchor = anchor_of(&path);
    assert_eq!(
        against(&path, &anchor),
        Anchoring::Matches { seq: 5, after: 0 }
    );
    append(&path, 100, 6..=8);
    // The head moved, so an exact head comparison no longer holds, and the
    // anchor still does.
    assert_ne!(anchor_of(&path).head, anchor.head);
    assert_eq!(
        against(&path, &anchor),
        Anchoring::Matches { seq: 5, after: 3 }
    );
}

#[test]
fn a_rewrite_a_restore_and_another_store_are_told_apart() {
    let d = tempdir().unwrap();
    let path = d.path().join("log.db");
    append(&path, 100, 1..=4);
    let early = d.path().join("early.db");
    std::fs::copy(&path, &early).unwrap();
    append(&path, 100, 5..=6);
    let anchor = anchor_of(&path);

    // An older sound copy put back: the anchor is past its end.
    assert_eq!(
        against(&early, &anchor),
        Anchoring::Ahead { seq: 6, last: 4 }
    );
    // The same after the newest record is removed and the counter reset,
    // which the chain alone accepts.
    let cut = d.path().join("cut.db");
    std::fs::copy(&path, &cut).unwrap();
    tamper(
        &cut,
        "DELETE FROM events WHERE seq=6; UPDATE sqlite_sequence SET seq=5",
    );
    let chain = Reader::open(&cut).unwrap().verify().unwrap();
    assert_eq!(chain.finding, Finding::Intact);
    assert_eq!(against(&cut, &anchor), Anchoring::Ahead { seq: 6, last: 5 });

    // The file rewritten from the fourth record on, with every later link
    // recomputed: intact on its own, in conflict with the anchor.
    let rewritten = d.path().join("rewritten.db");
    std::fs::copy(&path, &rewritten).unwrap();
    tamper(
        &rewritten,
        "DELETE FROM events WHERE seq>=4; UPDATE sqlite_sequence SET seq=3",
    );
    {
        let mut j = Journal::open(&rewritten, 100).unwrap();
        for id in ["forged", "5", "6"] {
            j.append(&event(id)).unwrap();
        }
    }
    let chain = Reader::open(&rewritten).unwrap().verify().unwrap();
    assert_eq!((chain.finding, chain.records), (Finding::Intact, 6));
    assert_eq!(against(&rewritten, &anchor), Anchoring::Conflict { seq: 6 });

    // A store that was created again.
    let other = d.path().join("other.db");
    append(&other, 100, 1..=6);
    assert_eq!(against(&other, &anchor), Anchoring::OtherStore);
    assert_eq!(
        Reader::open(&other).unwrap().verify().unwrap().finding,
        Finding::Intact
    );
}

#[test]
fn an_anchor_before_at_and_after_the_retention_boundary() {
    let d = tempdir().unwrap();
    let path = d.path().join("log.db");
    append(&path, 3, 1..=2);
    let old = anchor_of(&path); // sequence 2
    append(&path, 3, 3..=4);
    let boundary = anchor_of(&path); // sequence 4
    append(&path, 3, 5..=5);
    let kept = anchor_of(&path); // sequence 5
    append(&path, 3, 6..=7);
    // Rows 1-4 are gone. The chain starts after 4 with the link of 4.
    assert_eq!(anchor_of(&path).origin_seq, 4);
    assert_eq!(
        against(&path, &kept),
        Anchoring::Matches { seq: 5, after: 2 }
    );
    assert_eq!(
        against(&path, &boundary),
        Anchoring::Matches { seq: 4, after: 3 }
    );
    assert_eq!(against(&path, &old), Anchoring::Older { seq: 2, first: 5 });

    // At the boundary only the kept link is compared.
    tamper(&path, "UPDATE chain SET origin_link=zeroblob(32)");
    assert_eq!(against(&path, &boundary), Anchoring::Conflict { seq: 4 });
}

#[test]
fn an_empty_store_and_rows_from_schema_one() {
    let d = tempdir().unwrap();
    let path = d.path().join("log.db");
    drop(Journal::open(&path, 100).unwrap());
    let empty = anchor_of(&path);
    assert!(empty.is_empty());
    assert_eq!((empty.origin_seq, empty.last_seq), (0, 0));
    assert_eq!(empty.head, empty.origin_link);
    assert_eq!(
        against(&path, &empty),
        Anchoring::Matches { seq: 0, after: 0 }
    );
    append(&path, 100, 1..=2);
    assert_eq!(
        against(&path, &empty),
        Anchoring::Matches { seq: 0, after: 2 }
    );

    // A schema 1 file has no chain: no anchor can be made or matched.
    let old = d.path().join("old.db");
    sqlite::open(&old)
        .unwrap()
        .execute(
            "CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT NOT NULL, id TEXT NOT NULL, body TEXT NOT NULL, UNIQUE(source,id));
             CREATE TABLE progress(singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                cursor INTEGER NOT NULL CHECK(cursor>=0));
             INSERT INTO progress VALUES(1,0);
             INSERT INTO events(source,id,body) VALUES('audit','a','{}');
             PRAGMA application_id=1347638602; PRAGMA user_version=1;",
        )
        .unwrap();
    let reader = Reader::open(&old).unwrap();
    assert_eq!(reader.verify().unwrap().anchor(), None);
    assert_eq!(
        reader.verify_against(&empty).unwrap().1,
        Anchoring::OtherStore
    );
    drop(reader);
    // After the upgrade the earlier row is counted in the anchor.
    append(&old, 100, 1..=1);
    let upgraded = anchor_of(&old);
    assert_eq!(
        (upgraded.origin_seq, upgraded.last_seq, upgraded.unchained),
        (1, 2, 1)
    );
}

#[test]
fn a_broken_chain_gives_no_anchor_and_reaches_none() {
    let d = tempdir().unwrap();
    let path = d.path().join("log.db");
    append(&path, 100, 1..=5);
    let anchor = anchor_of(&path);
    tamper(
        &path,
        "UPDATE events SET body=replace(body,'deny','allow') WHERE seq=2",
    );
    let (chain, anchoring) = Reader::open(&path)
        .unwrap()
        .verify_against(&anchor)
        .unwrap();
    assert_eq!(chain.finding, Finding::Altered { seq: 2 });
    assert_eq!(chain.anchor(), None);
    assert_eq!(anchoring, Anchoring::NotReached { seq: 5 });
}

#[test]
fn a_record_added_while_checking_is_in_neither_result() {
    let d = tempdir().unwrap();
    let path = d.path().join("log.db");
    append(&path, 100, 1..=3);
    let anchor = anchor_of(&path);
    let reader = Reader::open(&path).unwrap();
    // The reader is open while the writer appends: each check sees one
    // consistent state, before or after, never a mix.
    let before = reader.verify_against(&anchor).unwrap();
    append(&path, 100, 4..=4);
    let after = reader.verify_against(&anchor).unwrap();
    assert_eq!(before.1, Anchoring::Matches { seq: 3, after: 0 });
    assert_eq!(before.0.records, 3);
    assert_eq!(after.1, Anchoring::Matches { seq: 3, after: 1 });
    assert_eq!(after.0.records, 4);
}
