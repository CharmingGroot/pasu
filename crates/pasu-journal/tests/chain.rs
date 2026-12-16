//! The hash chain detects changes made to a journal after it was written.

use pasu_events::Event;
use pasu_journal::{Finding, Journal, Reader};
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

/// A journal of `count` records, kept whole.
fn journal(dir: &std::path::Path, count: u32) -> std::path::PathBuf {
    let path = dir.join("log.db");
    let mut j = Journal::open(&path, 1_000).unwrap();
    for n in 1..=count {
        j.append(&event(&n.to_string())).unwrap();
    }
    path
}

/// Change the file the way someone with write access would, behind the
/// journal's back.
fn tamper(path: &std::path::Path, sql: &str) {
    sqlite::open(path).unwrap().execute(sql).unwrap();
}

fn check(path: &std::path::Path) -> pasu_journal::Chain {
    Reader::open(path).unwrap().verify().unwrap()
}

#[test]
fn an_untouched_journal_is_intact_and_checking_changes_nothing() {
    let d = tempdir().unwrap();
    let path = journal(d.path(), 5);
    let before = std::fs::read(&path).unwrap();
    let chain = check(&path);
    assert_eq!(chain.finding, Finding::Intact);
    assert_eq!((chain.first, chain.records, chain.unchained), (1, 5, 0));
    assert_eq!(chain.head.as_ref().map(String::len), Some(64));
    assert_eq!(chain.store.len(), 32);
    assert_eq!(std::fs::read(&path).unwrap(), before);

    // Another record moves the head. The same file gives the same head.
    assert_eq!(check(&path).head, chain.head);
    Journal::open(&path, 1_000)
        .unwrap()
        .append(&event("6"))
        .unwrap();
    let longer = check(&path);
    assert_eq!((longer.finding, longer.records), (Finding::Intact, 6));
    assert_ne!(longer.head, chain.head);
}

#[test]
fn a_changed_record_is_found_at_its_sequence_number() {
    let d = tempdir().unwrap();
    let path = journal(d.path(), 5);
    tamper(
        &path,
        "UPDATE events SET body=replace(body,'\"deny\"','\"allow\"') WHERE seq=3",
    );
    let chain = check(&path);
    assert_eq!(chain.finding, Finding::Altered { seq: 3 });
    assert_eq!(chain.records, 2, "the two records before it still verify");
    assert_eq!(chain.head, None);
}

#[test]
fn a_removed_record_is_found_and_so_is_a_removed_tail() {
    let d = tempdir().unwrap();
    let path = journal(d.path(), 5);
    tamper(&path, "DELETE FROM events WHERE seq=3");
    assert_eq!(check(&path).finding, Finding::Missing { from: 3, to: 3 });

    let d = tempdir().unwrap();
    let path = journal(d.path(), 5);
    tamper(&path, "DELETE FROM events WHERE seq>=4");
    assert_eq!(check(&path).finding, Finding::Missing { from: 4, to: 5 });

    // Everything removed: the numbers that were assigned are still known.
    let d = tempdir().unwrap();
    let path = journal(d.path(), 2);
    tamper(&path, "DELETE FROM events");
    assert_eq!(check(&path).finding, Finding::Missing { from: 1, to: 2 });
}

#[test]
fn two_exchanged_records_are_found_at_the_first_of_them() {
    let d = tempdir().unwrap();
    let path = journal(d.path(), 5);
    // Exchange the contents of rows 2 and 4, identities included.
    tamper(
        &path,
        "CREATE TEMP TABLE swap AS SELECT seq,source,id,body,link FROM events WHERE seq IN (2,4);
         DELETE FROM events WHERE seq IN (2,4);
         INSERT INTO events(seq,source,id,body,link)
           SELECT 6 - seq,source,id,body,link FROM swap;",
    );
    assert_eq!(check(&path).finding, Finding::Altered { seq: 2 });
}

#[test]
fn a_link_that_was_removed_or_replaced_is_a_change() {
    let d = tempdir().unwrap();
    let path = journal(d.path(), 3);
    tamper(&path, "UPDATE events SET link=NULL WHERE seq=2");
    assert_eq!(check(&path).finding, Finding::Altered { seq: 2 });
    let d = tempdir().unwrap();
    let path = journal(d.path(), 3);
    tamper(&path, "UPDATE events SET link=zeroblob(32) WHERE seq=3");
    assert_eq!(check(&path).finding, Finding::Altered { seq: 3 });
}

#[test]
fn retention_is_not_reported_and_a_removal_after_it_still_is() {
    let d = tempdir().unwrap();
    let path = d.path().join("log.db");
    let mut j = Journal::open(&path, 3).unwrap();
    for n in 1..=7 {
        j.append(&event(&n.to_string())).unwrap();
    }
    drop(j);
    let chain = check(&path);
    assert_eq!(chain.finding, Finding::Intact);
    assert_eq!(
        (chain.first, chain.records),
        (5, 3),
        "rows 1-4 were evicted"
    );

    // Opening with a smaller limit evicts more, and the rest still verifies.
    drop(Journal::open(&path, 2).unwrap());
    let chain = check(&path);
    assert_eq!(
        (chain.finding.clone(), chain.first, chain.records),
        (Finding::Intact, 6, 2)
    );

    // Removing the oldest kept row by hand is not retention.
    tamper(&path, "DELETE FROM events WHERE seq=6");
    assert_eq!(check(&path).finding, Finding::Missing { from: 6, to: 6 });
}

#[test]
fn rows_from_before_the_chain_are_counted_apart() {
    let d = tempdir().unwrap();
    let path = d.path().join("log.db");
    // A version 1 file, as written before the chain existed.
    let old = sqlite::open(&path).unwrap();
    old.execute(
        "CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL, id TEXT NOT NULL, body TEXT NOT NULL, UNIQUE(source,id));
         CREATE TABLE progress(singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            cursor INTEGER NOT NULL CHECK(cursor>=0));
         INSERT INTO progress VALUES(1,0);
         PRAGMA application_id=1347638602; PRAGMA user_version=1;",
    )
    .unwrap();
    for id in ["a", "b"] {
        let body = serde_json::to_string(&event(id)).unwrap();
        old.execute(format!(
            "INSERT INTO events(source,id,body) VALUES('audit','{id}','{body}')"
        ))
        .unwrap();
    }
    drop(old);

    // A reader upgrades nothing and says there is no chain.
    assert_eq!(check(&path).finding, Finding::NoChain);
    let before = std::fs::read(&path).unwrap();
    assert_eq!(check(&path).finding, Finding::NoChain);
    assert_eq!(std::fs::read(&path).unwrap(), before);

    // A writer starts the chain after the rows it found.
    let mut j = Journal::open(&path, 1_000).unwrap();
    j.append(&event("c")).unwrap();
    assert_eq!(
        j.replay(10).unwrap().records.len(),
        3,
        "old rows still replay"
    );
    drop(j);
    let chain = check(&path);
    assert_eq!(chain.finding, Finding::Intact);
    assert_eq!((chain.first, chain.records, chain.unchained), (3, 1, 2));
}

/// A link covers the sequence number, which consumers use to cite a record.
#[test]
fn records_that_were_renumbered_are_found() {
    let d = tempdir().unwrap();
    let path = journal(d.path(), 3);
    // Shift every record up by one and move the start of the chain with them.
    tamper(
        &path,
        "UPDATE events SET seq=seq+10; UPDATE events SET seq=seq-9;
         UPDATE chain SET origin_seq=1;
         UPDATE sqlite_sequence SET seq=4 WHERE name='events'",
    );
    assert_eq!(check(&path).finding, Finding::Altered { seq: 2 });
}
