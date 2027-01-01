//! Copies that the server makes by itself, and what happens when it cannot.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pasu_server::backup::{self, Backups, Copy, Plan, Reason};
use pasu_server::bus::{lock, Bus};
use pasu_server::config::Config;
use pasu_server::event::Raw;
use pasu_server::retain::Disk;
use pasu_server::store::{restore, verify, Store};
use tokio::sync::watch;

const HOUR: i64 = 60 * 60 * 1000;
const NOW: i64 = 1_800_000_000_000;
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

fn raw(id: usize, bytes: usize) -> Raw {
    Raw {
        id: id.to_string(),
        connector: "c".into(),
        received_at: NOW,
        body: "x".repeat(bytes),
    }
}

fn plan(dir: &Path, keep: usize) -> Plan {
    Plan {
        database: dir.join("db"),
        directory: dir.join("backups"),
        every: 24 * HOUR,
        keep,
    }
}

fn names(directory: &Path) -> Vec<String> {
    let entries = std::fs::read_dir(directory).unwrap();
    let mut names: Vec<_> = entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort_unstable();
    names
}

#[test]
fn the_last_copies_stay_and_no_other_file_is_touched() {
    let dir = tempfile::tempdir().unwrap();
    let plan = plan(dir.path(), 2);
    let _store = Store::open(&plan.database).unwrap();
    std::fs::create_dir(&plan.directory).unwrap();
    let foreign = [
        "db.20200101T000000Z.backup.old",
        "db.20200230T000000Z.backup",
        "db.by-hand.backup",
        "other.20200101T000000Z.backup",
    ];
    for name in foreign {
        std::fs::write(plan.directory.join(name), "").unwrap();
    }
    // A server that was killed left it.
    let partial = plan.directory.join("db.20200101T000000Z.backup.partial");
    std::fs::write(&partial, "half").unwrap();

    for day in 0..4 {
        plan.make(None, NOW + day * 24 * HOUR).unwrap();
    }
    let copies = plan.copies().unwrap();
    let times: Vec<_> = copies.iter().map(|copy| copy.at).collect();
    assert_eq!(times, [NOW + 72 * HOUR, NOW + 48 * HOUR]);
    copies.iter().for_each(|copy| verify(&copy.path).unwrap());
    let left: Vec<_> = names(&plan.directory)
        .into_iter()
        .filter(|name| !name.contains("2027"))
        .collect();
    assert_eq!(left, foreign);

    #[cfg(unix)]
    {
        let meta = std::fs::metadata(&copies[0].path).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions());
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn the_others_stay_when_a_copy_has_no_room_or_fails() {
    let dir = tempfile::tempdir().unwrap();
    let plan = plan(dir.path(), 1);
    let mut store = Store::open(&plan.database).unwrap();
    store.append(&[raw(0, 100)]).unwrap();
    std::fs::create_dir(&plan.directory).unwrap();
    plan.make(None, NOW).unwrap();

    let full = Disk {
        free: 4 * GIB,
        total: 500 * GIB,
    };
    let failure = plan.make(Some(full), NOW + HOUR).unwrap_err();
    assert_eq!(failure.reason, Reason::Space);
    let roomy = Disk {
        free: 4 * GIB + 100 * MIB,
        ..full
    };
    drop(store);
    let bytes = std::fs::read(&plan.database).unwrap();
    std::fs::write(&plan.database, &bytes[..bytes.len() / 2]).unwrap();
    let failure = plan.make(Some(roomy), NOW + HOUR).unwrap_err();
    assert_eq!(failure.reason, Reason::Failed);

    let times: Vec<_> = plan.copies().unwrap().iter().map(|copy| copy.at).collect();
    assert_eq!(times, [NOW]);
    assert_eq!(
        names(&plan.directory).len(),
        1,
        "nothing unfinished is left"
    );
}

#[test]
fn a_restart_makes_no_copy_before_its_time() {
    let plan = plan(Path::new("/nowhere"), 7);
    let copies = |times: &[i64]| -> Vec<_> {
        let copy = |at: &i64| Copy {
            path: "x".into(),
            at: *at,
            bytes: 1,
        };
        times.iter().map(copy).collect()
    };
    assert_eq!(plan.copies().unwrap(), []);
    assert_eq!(plan.due(&[], NOW), NOW);
    assert_eq!(
        plan.due(&copies(&[NOW - HOUR, NOW - 99 * HOUR]), NOW),
        NOW + 23 * HOUR
    );
    assert!(plan.due(&copies(&[NOW - 30 * HOUR]), NOW) < NOW);
    // The clock was wrong: there is none of the last day.
    assert_eq!(
        plan.due(&copies(&[NOW + 9999 * HOUR, NOW - HOUR]), NOW),
        NOW + 23 * HOUR
    );
}

/// Every record is stored while the copy is made, and the copy has all that
/// were there before it began.
#[tokio::test(flavor = "multi_thread")]
async fn receiving_goes_on_while_a_copy_is_made() {
    let dir = tempfile::tempdir().unwrap();
    let plan = plan(dir.path(), 3);
    let mut store = Store::open(&plan.database).unwrap();
    let before = 20_000;
    let all: Vec<_> = (0..before).map(|id| raw(id, 2000)).collect();
    store.append(&all).unwrap();
    let store = Arc::new(Mutex::new(store));
    let bus = Bus::new(Arc::clone(&store), 1_000_000);

    let (stop, stopped) = watch::channel(false);
    let backups = Arc::new(Backups::default());
    let run = tokio::spawn(backup::run(plan.clone(), Arc::clone(&backups), stopped));
    let ended = Arc::new(AtomicBool::new(false));
    let sender = {
        let ended = Arc::clone(&ended);
        std::thread::spawn(move || {
            let mut next = before;
            while !ended.load(Ordering::Relaxed) {
                bus.publish(&[raw(next, 2000)]).unwrap();
                next += 1;
            }
            next
        })
    };
    while backups.status().is_none_or(|status| status.count == 0) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    ended.store(true, Ordering::Relaxed);
    let sent = sender.join().unwrap();
    stop.send(true).unwrap();
    run.await.unwrap();

    assert!(sent > before + 10, "{sent}");
    let received = |store: &Store| store.read_after(0, usize::MAX).unwrap().len();
    assert_eq!(received(&lock(&store)), sent);
    let copy = &plan.copies().unwrap()[0];
    let other = dir.path().join("other");
    restore(&copy.path, &other, NOW).unwrap();
    let copied = received(&Store::open(&other).unwrap());
    assert!((before..=sent).contains(&copied), "{copied} of {sent}");
    let status = backups.status().unwrap();
    assert!(status.failure.is_none() && status.running_since.is_none());
    assert_eq!(status.next_at, copy.at + 24 * HOUR);
}

#[test]
fn the_configuration_says_where_how_often_and_how_many() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("server.yaml");
    let load = |text: &str| {
        let text = format!("database: data/db\napi_token_file: api\nconnectors: []\n{text}");
        std::fs::write(&file, text).unwrap();
        Config::load(&file)
    };
    let plan = load("").unwrap().backup().unwrap();
    assert_eq!(plan.directory, dir.path().join("data/backups"));
    assert_eq!((plan.every, plan.keep), (24 * HOUR, 7));
    let plan = load("backup: {directory: ../other, every_hours: 6, keep: 2}");
    let plan = plan.unwrap().backup().unwrap();
    assert_eq!(plan.directory, dir.path().join("../other"));
    assert_eq!((plan.every, plan.keep), (6 * HOUR, 2));
    assert!(load("backup: {keep: 0}").unwrap().backup().is_none());
    assert!(load("backup: {every_hours: 0}").is_err());
    assert!(load("backup: {keeps: 1}").is_err());
}
