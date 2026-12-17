//! `pasu-analyze verify --events`: a run record file against its companion.

use std::path::{Path, PathBuf};
use std::process::Command;

use pasu_integrity::{header, Generation, Position};
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_pasu-analyze");
const GENERATION: Generation = Generation([9; 16]);

fn row(n: u32) -> Vec<u8> {
    format!("{{\"n\":{n}}}\n").into_bytes()
}

/// A pair of `count` rows, written the way a writer does.
fn pair(dir: &Path, name: &str, generation: Generation, count: u32) -> PathBuf {
    let (mut data, mut companion) = (Vec::new(), header(&generation));
    let mut at = Position::new(generation);
    for n in 1..=count {
        let (entry, next) = at.append(&row(n)).unwrap();
        data.extend(row(n));
        companion.extend(entry.encode());
        at = next;
    }
    let path = dir.join(name);
    std::fs::write(&path, data).unwrap();
    std::fs::write(chain(&path), companion).unwrap();
    path
}

fn chain(events: &Path) -> PathBuf {
    PathBuf::from(format!("{}.chain", events.display()))
}

fn verify(events: &Path, extra: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(BIN)
        .args(["verify", "--events", events.to_str().unwrap()])
        .args(extra)
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn finding(events: &Path, extra: &[&str]) -> (Option<i32>, Value) {
    let mut args = vec!["--format", "json"];
    args.extend(extra);
    let (code, stdout, stderr) = verify(events, &args);
    (
        code,
        serde_json::from_str(&stdout).unwrap_or_else(|_| panic!("{stderr}")),
    )
}

fn both(events: &Path) -> (Vec<u8>, Option<Vec<u8>>) {
    (
        std::fs::read(events).unwrap(),
        std::fs::read(chain(events)).ok(),
    )
}

#[test]
fn an_intact_pair_passes_and_checking_changes_neither_file() {
    let dir = tempfile::tempdir().unwrap();
    let events = pair(dir.path(), "run.jsonl", GENERATION, 5);
    let before = both(&events);
    let (code, report) = finding(&events, &[]);
    assert_eq!(code, Some(0));
    assert_eq!(report["finding"]["kind"], "intact");
    assert_eq!(
        (&report["verified"], &report["stable"], &report["passes"]),
        (&true.into(), &true.into(), &true.into())
    );
    assert_eq!(
        (&report["rows"], &report["medium"]),
        (&5.into(), &"run-jsonl".into())
    );
    assert_eq!(report["end"], report["bytes"]);
    assert_eq!(report["generation"], GENERATION.to_string());
    let (code, text, _) = verify(&events, &[]);
    assert_eq!(code, Some(0));
    assert!(text.starts_with("intact: 5 row(s) verify"), "{text}");
    assert!(text.contains("cannot be ruled out"), "{text}");
    assert_eq!(both(&events), before);

    // An empty pair is intact and has no row.
    let empty = pair(dir.path(), "empty.jsonl", GENERATION, 0);
    let (code, report) = finding(&empty, &[]);
    assert_eq!((code, &report["rows"]), (Some(0), &0.into()));
}

#[test]
fn every_kind_of_damage_fails_and_says_how_far_the_rows_verify() {
    let dir = tempfile::tempdir().unwrap();
    let sound = pair(dir.path(), "run.jsonl", GENERATION, 5);
    let (data, companion) = both(&sound);
    let companion = companion.unwrap();
    let case = |name: &str, data: &[u8], companion: Option<&[u8]>| {
        let path = dir.path().join(name);
        std::fs::write(&path, data).unwrap();
        if let Some(companion) = companion {
            std::fs::write(chain(&path), companion).unwrap();
        }
        let (code, report) = finding(&path, &[]);
        assert_eq!(code, Some(1), "{name} passed");
        assert_eq!(
            (&report["verified"], &report["passes"]),
            (&false.into(), &false.into())
        );
        report
    };

    // A row changed in the middle.
    let mut changed = data.clone();
    changed[9] = b'8';
    let report = case("changed", &changed, Some(&companion));
    assert_eq!(
        report["finding"],
        serde_json::json!({"kind":"altered","seq":2})
    );
    assert_eq!(report["rows"], 1);

    // Two rows exchanged.
    let mut exchanged = data[..8].to_vec();
    exchanged.extend_from_slice(&data[16..24]);
    exchanged.extend_from_slice(&data[8..16]);
    exchanged.extend_from_slice(&data[24..]);
    assert_eq!(
        case("exchanged", &exchanged, Some(&companion))["finding"]["seq"],
        2
    );

    // The end of the record file removed.
    let report = case("cut", &data[..24], Some(&companion));
    assert_eq!(
        report["finding"],
        serde_json::json!({"kind":"companion_ahead","seq":4})
    );
    assert_eq!(report["rows"], 3);

    // A row with no entry, whole and then torn: the state a writer leaves
    // when it stops between the two files.
    let mut ahead = data.clone();
    ahead.extend(row(6));
    let report = case("ahead", &ahead, Some(&companion));
    assert_eq!(
        report["finding"],
        serde_json::json!({"kind":"data_ahead","bytes":8,"partial":false})
    );
    assert_eq!(
        (&report["rows"], &report["end"], &report["bytes"]),
        (&5.into(), &40.into(), &48.into())
    );
    ahead.extend_from_slice(b"{\"n\":");
    assert_eq!(
        case("torn", &ahead, Some(&companion))["finding"]["partial"],
        true
    );

    // No companion file, one that is cut, and one for another generation.
    assert_eq!(case("bare", &data, None)["finding"]["kind"], "unchained");
    let report = case("partial", &data, Some(&companion[..companion.len() - 10]));
    assert_eq!(
        report["finding"],
        serde_json::json!({"kind":"malformed","why":{"part":"partial_entry"}})
    );
    // A companion file for other rows under another generation.
    let other = pair(dir.path(), "other.jsonl", Generation([1; 16]), 4);
    let foreign = std::fs::read(chain(&other)).unwrap();
    assert_eq!(
        case("foreign", &data, Some(&foreign))["finding"]["kind"],
        "data_ahead"
    );

    // The same rows with a companion made for them under another
    // generation are a consistent pair: both files were replaced together.
    // On its own that passes. The anchor of the original pair refuses it.
    let anchor = dir.path().join("sound.anchor");
    assert_eq!(
        finding(&sound, &["--export-anchor", anchor.to_str().unwrap()]).0,
        Some(0)
    );
    let replaced = pair(dir.path(), "replaced.jsonl", Generation([1; 16]), 5);
    assert_eq!(std::fs::read(&replaced).unwrap(), data);
    assert_eq!(finding(&replaced, &[]).0, Some(0));
    let (code, report) = finding(&replaced, &["--anchor", anchor.to_str().unwrap()]);
    assert_eq!(
        (code, &report["anchor"]["status"]),
        (Some(1), &"other_store".into())
    );

    let (_, text, _) = verify(&dir.path().join("cut"), &[]);
    assert!(text.starts_with("COMPANION AHEAD from row 4"), "{text}");
    let (_, text, _) = verify(&dir.path().join("bare"), &[]);
    assert!(text.starts_with("no companion file"), "{text}");
}

#[test]
fn a_head_or_an_anchor_kept_elsewhere_ties_the_pair_to_an_earlier_state() {
    let dir = tempfile::tempdir().unwrap();
    let events = pair(dir.path(), "run.jsonl", GENERATION, 3);
    let anchor = dir.path().join("three.anchor");
    let (code, report) = finding(&events, &["--export-anchor", anchor.to_str().unwrap()]);
    assert_eq!((code, &report["exported"]), (Some(0), &true.into()));
    let head = report["head"].as_str().unwrap().to_string();
    let text = std::fs::read_to_string(&anchor).unwrap();
    assert!(
        text.contains("medium run-jsonl\n") && text.contains("domain pasu-run-jsonl-chain-v1\n")
    );
    assert!(text.contains(&format!("store {GENERATION}\n")) && text.contains("last-seq 3\n"));

    // An existing anchor file is never replaced.
    let (code, _, stderr) = verify(&events, &["--export-anchor", anchor.to_str().unwrap()]);
    assert_ne!(code, Some(0));
    assert!(stderr.contains("three.anchor"), "{stderr}");

    assert_eq!(finding(&events, &["--expect-head", &head]).0, Some(0));
    assert_eq!(
        finding(&events, &["--expect-head", &"0".repeat(64)]).0,
        Some(1)
    );

    // More rows written later: the anchor still matches, and says how many
    // rows after it are checked against nothing outside the pair.
    let grown = pair(dir.path(), "run.jsonl", GENERATION, 5);
    let (code, report) = finding(&grown, &["--anchor", anchor.to_str().unwrap()]);
    assert_eq!(code, Some(0));
    assert_eq!(
        report["anchor"],
        serde_json::json!({"status":"matches","anchored_through":3,"local_only":2})
    );

    // The same number of rows removed from the end of both files: intact
    // on its own, and caught by the anchor.
    let shrunk = pair(dir.path(), "run.jsonl", GENERATION, 2);
    assert_eq!(finding(&shrunk, &[]).0, Some(0));
    let (code, report) = finding(&shrunk, &["--anchor", anchor.to_str().unwrap()]);
    assert_eq!(code, Some(1));
    assert_eq!(
        report["anchor"],
        serde_json::json!({"status":"ahead","seq":3,"last":2})
    );

    // Both files rewritten with other rows under the same generation.
    let (mut data, mut companion) = (Vec::new(), header(&GENERATION));
    let mut at = Position::new(GENERATION);
    for n in [1, 9, 3] {
        let (entry, next) = at.append(&row(n)).unwrap();
        data.extend(row(n));
        companion.extend(entry.encode());
        at = next;
    }
    std::fs::write(&events, data).unwrap();
    std::fs::write(chain(&events), companion).unwrap();
    assert_eq!(
        finding(&events, &[]).0,
        Some(0),
        "a rewrite is intact on its own"
    );
    let (code, report) = finding(&events, &["--anchor", anchor.to_str().unwrap()]);
    assert_eq!(
        (code, &report["anchor"]["status"]),
        (Some(1), &"conflict".into())
    );
}

#[test]
fn an_anchor_of_another_pair_or_of_a_journal_is_never_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let events = pair(dir.path(), "run.jsonl", GENERATION, 3);
    let other = pair(dir.path(), "other.jsonl", Generation([1; 16]), 3);
    let foreign = dir.path().join("other.anchor");
    assert_eq!(
        finding(&other, &["--export-anchor", foreign.to_str().unwrap()]).0,
        Some(0)
    );
    let (code, report) = finding(&events, &["--anchor", foreign.to_str().unwrap()]);
    assert_eq!(
        (code, &report["anchor"]["status"]),
        (Some(1), &"other_store".into())
    );

    // The pair's own anchor relabelled as a journal's, and with the
    // journal's domain.
    let own = dir.path().join("own.anchor");
    finding(&events, &["--export-anchor", own.to_str().unwrap()]);
    let text = std::fs::read_to_string(&own).unwrap();
    let own_store = format!("store {GENERATION}");
    let other_store = format!("store {}", "0".repeat(32));
    for (from, to) in [
        ("medium run-jsonl", "medium journal"),
        (
            "domain pasu-run-jsonl-chain-v1",
            "domain pasu-journal-chain-v1",
        ),
        // Every link is the pair's own and only the store is another's.
        (own_store.as_str(), other_store.as_str()),
    ] {
        let relabelled = dir.path().join("relabelled.anchor");
        std::fs::write(&relabelled, text.replace(from, to)).unwrap();
        let (code, report) = finding(&events, &["--anchor", relabelled.to_str().unwrap()]);
        assert_eq!(
            (code, &report["anchor"]["status"]),
            (Some(1), &"other_store".into()),
            "{to}"
        );
    }
    // A pair with no companion has no generation to compare.
    let bare = dir.path().join("bare.jsonl");
    std::fs::write(&bare, row(1)).unwrap();
    let (code, report) = finding(&bare, &["--anchor", own.to_str().unwrap()]);
    assert_eq!(
        (code, &report["anchor"]["status"]),
        (Some(1), &"other_store".into())
    );
}

#[test]
fn nothing_is_anchored_that_did_not_pass() {
    let dir = tempfile::tempdir().unwrap();
    let events = pair(dir.path(), "run.jsonl", GENERATION, 3);
    let mut data = std::fs::read(&events).unwrap();
    data.extend(row(4));
    std::fs::write(&events, data).unwrap();
    let anchor = dir.path().join("no.anchor");
    let (code, report) = finding(&events, &["--export-anchor", anchor.to_str().unwrap()]);
    assert_eq!((code, &report["exported"]), (Some(1), &false.into()));
    assert!(!anchor.exists());
    let (_, text, _) = verify(&events, &["--export-anchor", anchor.to_str().unwrap()]);
    assert!(text.contains("no anchor written"), "{text}");
    let bare = dir.path().join("bare.jsonl");
    std::fs::write(&bare, row(1)).unwrap();
    assert_eq!(
        finding(&bare, &["--export-anchor", anchor.to_str().unwrap()]).0,
        Some(1)
    );
    assert!(!anchor.exists());
}

#[test]
fn one_input_is_checked_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let events = pair(dir.path(), "run.jsonl", GENERATION, 1);
    let out = Command::new(BIN)
        .args([
            "verify",
            "--events",
            events.to_str().unwrap(),
            "--journal",
            "x.db",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be used with"));
    let out = Command::new(BIN).arg("verify").output().unwrap();
    assert!(!out.status.success());
    let (code, _, stderr) = verify(&dir.path().join("missing.jsonl"), &[]);
    assert_ne!(code, Some(0));
    assert!(stderr.contains("missing.jsonl"), "{stderr}");
}

/// A writer appends to the record file first and to the companion second.
/// A reader that lands between the two must not call the pair damaged.
#[test]
fn a_pair_that_changes_while_it_is_read_is_read_again() {
    use pasu_analyze::run_chain::check_between;
    use pasu_integrity::Finding;
    use std::io::Write as _;

    let dir = tempfile::tempdir().unwrap();
    let events = pair(dir.path(), "run.jsonl", GENERATION, 3);
    let append = |path: &Path, bytes: &[u8]| {
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(bytes).unwrap();
    };

    // A writer finishes one append during the first read. The first read saw
    // neither or one half; the second sees a whole pair of four rows.
    let whole = pair(dir.path(), "four.jsonl", GENERATION, 4);
    let entry = std::fs::read(chain(&whole)).unwrap();
    let entry = entry[entry.len() - pasu_integrity::ENTRY_BYTES..].to_vec();
    let mut first = true;
    let checked = check_between(&events, &mut || {
        if std::mem::take(&mut first) {
            append(&events, &row(4));
            append(&chain(&events), &entry);
        }
    })
    .unwrap();
    assert!(checked.stable);
    assert_eq!(
        (checked.report.finding, checked.report.verified),
        (Finding::Intact, 4)
    );

    // A writer that never stops: nothing is confirmed, and nothing is called
    // damaged or anchored.
    let mut n = 100;
    let checked = check_between(&events, &mut || {
        n += 1;
        append(&events, &row(n));
    })
    .unwrap();
    assert!(!checked.stable);
    assert!(!checked.intact() && !checked.passes(None));
    assert_eq!(checked.anchor(), None);

    // Left alone again, the rows without entries are reported as they are.
    let (code, report) = finding(&events, &[]);
    assert_eq!(code, Some(1));
    assert_eq!(
        (&report["stable"], &report["finding"]["kind"]),
        (&true.into(), &"data_ahead".into())
    );
    assert_eq!(report["rows"], 4);
}

/// An anchor of this chain is issued in one form: it starts at row 0 with
/// the start link and counts no row outside the chain. One that says
/// otherwise was not issued for a run record file, whatever else it holds.
#[test]
fn an_anchor_that_this_chain_never_issues_matches_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let events = pair(dir.path(), "run.jsonl", GENERATION, 3);
    let own = dir.path().join("own.anchor");
    assert_eq!(
        finding(&events, &["--export-anchor", own.to_str().unwrap()]).0,
        Some(0)
    );
    let text = std::fs::read_to_string(&own).unwrap();
    assert!(text.contains("unchained 0\n") && text.contains("origin-seq 0\n"));
    // The pair's own anchor still matches.
    let (code, report) = finding(&events, &["--anchor", own.to_str().unwrap()]);
    assert_eq!(
        (code, &report["anchor"]["status"]),
        (Some(0), &"matches".into())
    );

    for (from, to) in [
        ("unchained 0", "unchained 1"),
        ("unchained 0", "unchained 7"),
        ("origin-seq 0", "origin-seq 1"),
    ] {
        let changed = dir.path().join("changed.anchor");
        std::fs::write(&changed, text.replace(from, to)).unwrap();
        let again = dir.path().join("again.anchor");
        let (code, report) = finding(
            &events,
            &[
                "--anchor",
                changed.to_str().unwrap(),
                "--export-anchor",
                again.to_str().unwrap(),
            ],
        );
        assert_eq!(code, Some(1), "{to} passed");
        assert_eq!(report["anchor"]["status"], "other_store", "{to}");
        assert_eq!(
            (&report["passes"], &report["exported"]),
            (&false.into(), &false.into())
        );
        assert!(!again.exists(), "{to}: a new anchor was issued");
        let (code, text, _) = verify(&events, &["--anchor", changed.to_str().unwrap()]);
        assert_eq!(code, Some(1));
        assert!(text.contains("Nothing is confirmed"), "{text}");
    }

    // An empty pair anchors at row 0, and that anchor matches.
    let empty = pair(dir.path(), "empty.jsonl", GENERATION, 0);
    let zero = dir.path().join("zero.anchor");
    assert_eq!(
        finding(&empty, &["--export-anchor", zero.to_str().unwrap()]).0,
        Some(0)
    );
    let (code, report) = finding(&events, &["--anchor", zero.to_str().unwrap()]);
    assert_eq!(code, Some(0));
    assert_eq!(
        report["anchor"],
        serde_json::json!({"status":"matches","anchored_through":0,"local_only":3})
    );
}

/// While the pair does not hold still, how it relates to an anchor is not
/// known either. Nothing is stated about it.
#[test]
fn an_unstable_read_is_compared_with_no_anchor() {
    use pasu_analyze::run_chain::{check, check_between};
    use std::io::Write as _;

    let dir = tempfile::tempdir().unwrap();
    let events = pair(dir.path(), "run.jsonl", GENERATION, 3);
    let anchor = check(&events).unwrap().anchor().unwrap();
    assert!(check(&events).unwrap().compare(&anchor).is_some());
    let mut n = 100;
    let unstable = check_between(&events, &mut || {
        n += 1;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&events)
            .unwrap();
        file.write_all(&row(n)).unwrap();
    })
    .unwrap();
    assert!(!unstable.stable);
    assert_eq!(unstable.compare(&anchor), None);
}
