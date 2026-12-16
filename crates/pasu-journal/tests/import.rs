use pasu_events::Verdict;
use pasu_journal::{Error, Journal, Record};
use tempfile::tempdir;

const LEGACY: &str = r#"{"layer":"proxy-tool","subject":"sensitive-name","verdict":"deny","reason":"sensitive-reason"}"#;

#[test]
fn retry_after_restart_is_idempotent_and_secrets_are_omitted() {
    let d = tempdir().unwrap();
    let path = d.path().join("events.db");
    let data = format!("{LEGACY}\r\n{LEGACY}\n");
    let mut j = Journal::open(&path, 2).unwrap();
    assert_eq!(
        j.import_audit("batch01", data.as_bytes()).unwrap().stored,
        2
    );
    drop(j);
    let mut j = Journal::open(&path, 2).unwrap();
    let result = j.import_audit("batch01", data.as_bytes()).unwrap();
    assert_eq!((result.stored, result.duplicates), (0, 2));
    let page = j.replay(2).unwrap();
    assert_eq!(page.records.len(), 2);
    let Record::Legacy(row) = &page.records[0].1 else {
        panic!()
    };
    assert_eq!(row.verdict, Verdict::Deny);
    assert_eq!(row.line, 1);
    assert_eq!(row.batch, "batch01");
    assert!(!format!("{row:?}").contains("sensitive"));
    drop(j);
    let bytes = std::fs::read(path).unwrap();
    assert!(!bytes.windows(9).any(|w| w == b"sensitive"));
}

#[test]
fn conflicting_content_does_not_change_original() {
    let mut j = Journal::open(":memory:", 3).unwrap();
    j.import_audit("b", LEGACY.as_bytes()).unwrap();
    let changed = LEGACY.replace("sensitive-name", "changed");
    assert!(matches!(
        j.import_audit("b", changed.as_bytes()),
        Err(Error::Conflict)
    ));
    assert_eq!(j.replay(2).unwrap().records.len(), 1);
}

#[test]
fn malformed_tail_unknown_version_or_limit_roll_back_entire_batch() {
    let mut j = Journal::open(":memory:", 1).unwrap();
    for tail in [
        "{".to_string(),
        LEGACY.replace("{", "{\"version\":2,"),
        LEGACY.into(),
        "a".repeat(pasu_events::MAX_BYTES + 1),
        LEGACY.replace("\"deny\"", "\"other\""),
    ] {
        let input = format!("{LEGACY}\n{tail}\n");
        assert!(j.import_audit("b", input.as_bytes()).is_err());
        assert!(j.replay(2).unwrap().records.is_empty());
    }
    assert!(j.import_audit("../log", LEGACY.as_bytes()).is_err());
    assert!(j.import_audit("b", "".as_bytes()).is_err());
}

#[test]
fn mixed_page_keeps_real_observations_separate() {
    let mut j = Journal::open(":memory:", 2).unwrap();
    let e = pasu_events::Event::decode(
        r#"{"version":1,"source":"audit","id":"one","evidence":"ref:1",
    "occurred":{"clock":"unix","ns":1,"precision_ns":1},
    "collected":{"clock":"unix","ns":2,"precision_ns":1},
    "quality":"observed","kind":"decision","verdict":"allow"}"#,
    )
    .unwrap();
    j.append(&e).unwrap();
    j.import_audit("b", LEGACY.as_bytes()).unwrap();
    assert!(matches!(
        j.import_audit("c", LEGACY.as_bytes()),
        Err(Error::InvalidLimit)
    ));
    let page = j.replay(2).unwrap();
    assert!(matches!(page.records[0].1, Record::Observation(_)));
    assert!(matches!(page.records[1].1, Record::Legacy(_)));
    j.ack(1).unwrap();
    assert_eq!(j.replay(2).unwrap().records.len(), 1);
}

#[test]
fn smaller_import_limit_cannot_trim_existing_rows() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("retain.db");
    Journal::open(&path, 3)
        .unwrap()
        .import_audit("a", format!("{LEGACY}\n{LEGACY}").as_bytes())
        .unwrap();
    assert!(matches!(
        Journal::open_for_import(&path, 1),
        Err(Error::InvalidLimit)
    ));
    let mut j = Journal::open(&path, 3).unwrap();
    assert_eq!(j.replay(2).unwrap().records.len(), 2);
    assert!(matches!(
        j.import_audit("a", LEGACY.as_bytes()),
        Err(Error::Conflict)
    ));
}

#[test]
fn input_failure_cancels_partial_import() {
    use std::io::{self, BufReader, Read};
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("failure"))
        }
    }
    let mut j = Journal::open(":memory:", 3).unwrap();
    let input = format!("{LEGACY}\n");
    let stream = BufReader::new(input.as_bytes().chain(Broken));
    assert!(matches!(j.import_audit("a", stream), Err(Error::Read(_))));
    assert!(j.replay(2).unwrap().records.is_empty());
}
