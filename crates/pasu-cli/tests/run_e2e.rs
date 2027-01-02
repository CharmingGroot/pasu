//! End-to-end test for the `pasu run` product CLI — the README's first
//! quickstart. Proves the whole path on a real kernel: policy YAML → lowering →
//! dedicated cgroup → eBPF attach → the wrapped command's egress is enforced —
//! and that a rejected policy fails closed (the command never starts).
//!
//! Same opt-in gating as the egress E2E: PASU_E2E_KERNEL + root, self-skips
//! elsewhere. Run:
//!   sudo env PASU_E2E_KERNEL=1 cargo test -p pasu-cli --test run_e2e -- --test-threads=1

use std::process::Command;

/// The `pasu` binary, injected by cargo for integration tests of this package.
const PASU_BIN: &str = env!("CARGO_BIN_EXE_pasu");
/// Allowlisted destination (Cloudflare) — must connect from inside the guard.
const ALLOWED_IP: &str = "1.0.0.1";
/// Not in the allowlist — must be dropped under default-deny.
const DENIED_IP: &str = "1.1.1.1";

/// Policy whose only kernel-expressible allow is ALLOWED_IP (default deny).
const POLICY: &str = "rules:\n  - name: allow-cf\n    match: { host: \"1.0.0.1\" }\n    action: allow\ndefault: deny\n";

/// A policy pasu must refuse to lower (fail-open default).
const BAD_POLICY: &str = "rules: []\ndefault: allow\n";

fn e2e_enabled() -> bool {
    std::env::var_os("PASU_E2E_KERNEL").is_some()
}

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn should_skip() -> bool {
    if !e2e_enabled() {
        eprintln!("SKIP: kernel e2e is opt-in — set PASU_E2E_KERNEL=1 on a root-capable host.");
        return true;
    }
    if !is_root() {
        eprintln!("SKIP: PASU_E2E_KERNEL set but euid != 0 (BPF attach + cgroup need root).");
        return true;
    }
    false
}

/// Baseline TCP connect (no guard) so "offline" isn't mistaken for "blocked".
fn baseline_connects(ip: &str) -> bool {
    Command::new("bash")
        .args([
            "-c",
            &format!("timeout 3 bash -c 'exec 3<>/dev/tcp/{ip}/443'"),
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn write_policy(name: &str, yaml: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("pasu-run-e2e");
    std::fs::create_dir_all(&dir).expect("create policy dir");
    let path = dir.join(name);
    std::fs::write(&path, yaml).expect("write policy");
    path
}

/// `pasu run --policy <policy> -- <command...>` — returns the exit status.
fn pasu_run(policy: &std::path::Path, command: &[&str]) -> std::process::ExitStatus {
    let mut cmd = Command::new(PASU_BIN);
    cmd.arg("run").arg("--policy").arg(policy).arg("--");
    cmd.args(command);
    cmd.status().expect("spawn pasu run")
}

#[test]
fn run_permits_allowlisted_ip_and_drops_others() {
    if should_skip() {
        return;
    }
    if !baseline_connects(ALLOWED_IP) || !baseline_connects(DENIED_IP) {
        eprintln!("SKIP: no baseline connectivity (offline?).");
        return;
    }
    let policy = write_policy("rules.yaml", POLICY);

    // True negative: the policy-allowed IP is reachable from the guarded command.
    let allowed = pasu_run(
        &policy,
        &[
            "timeout",
            "5",
            "bash",
            "-c",
            &format!("exec 3<>/dev/tcp/{ALLOWED_IP}/443"),
        ],
    );
    assert!(
        allowed.success(),
        "policy-allowed {ALLOWED_IP} must be reachable under `pasu run`: {allowed}"
    );

    // True positive: a non-allowlisted IP is dropped (the connect times out).
    let denied = pasu_run(
        &policy,
        &[
            "timeout",
            "5",
            "bash",
            "-c",
            &format!("exec 3<>/dev/tcp/{DENIED_IP}/443"),
        ],
    );
    assert!(
        !denied.success(),
        "non-allowlisted {DENIED_IP} must be DROPPED under `pasu run`"
    );
}

#[test]
fn run_fails_closed_on_default_allow_policy() {
    if should_skip() {
        return;
    }
    let policy = write_policy("bad.yaml", BAD_POLICY);
    let marker = std::env::temp_dir().join("pasu-run-e2e/should-not-exist");
    let _ = std::fs::remove_file(&marker);

    // Fail-closed contract: a fail-open policy is rejected BEFORE the command
    // runs — pasu exits non-zero and the command has no side effect.
    let status = pasu_run(&policy, &["touch", marker.to_str().expect("utf8 path")]);
    assert!(
        !status.success(),
        "`pasu run` must refuse a default-allow policy"
    );
    assert!(
        !marker.exists(),
        "the guarded command must never start when the policy is rejected"
    );
}

/// `pasu run --events <file> [--run-id <id>] -- <command...>`.
fn pasu_run_recorded(events: &std::path::Path, run_id: Option<&str>, command: &[&str]) -> Command {
    let policy = write_policy("rules.yaml", POLICY);
    let mut cmd = Command::new(PASU_BIN);
    cmd.arg("run").arg("--policy").arg(policy);
    cmd.arg("--events").arg(events);
    if let Some(id) = run_id {
        cmd.arg("--run-id").arg(id);
    }
    cmd.arg("--").args(command);
    cmd
}

fn companion(events: &std::path::Path) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("{}.chain", events.display()))
}

/// Remove a record file of an earlier test together with its companion.
fn fresh(events: &std::path::Path) {
    let _ = std::fs::remove_file(events);
    let _ = std::fs::remove_file(companion(events));
}

/// The record file against its companion, as `pasu-analyze verify` reads it.
fn chain_of(events: &std::path::Path) -> pasu_integrity::Report {
    let data = std::fs::read(events).expect("read events");
    let chain = std::fs::read(companion(events)).ok();
    pasu_integrity::verify(&data, chain.as_deref())
}

/// Every row of the file is chained, in the order it was written.
fn assert_chained(events: &std::path::Path) {
    let rows = std::fs::read_to_string(events)
        .expect("read events")
        .lines()
        .count();
    let report = chain_of(events);
    assert_eq!(report.finding, pasu_integrity::Finding::Intact);
    assert_eq!(report.verified, rows as u64);
}

fn events_in(path: &std::path::Path) -> Vec<pasu_events::Event> {
    std::fs::read_to_string(path)
        .expect("read events")
        .lines()
        .map(|line| pasu_events::Event::decode(line).expect("a valid record"))
        .collect()
}

/// Two guarded commands at once, writing to one file: each gets its own run,
/// in its own cgroup, and neither interval is missing its end.
#[test]
fn concurrent_runs_record_separate_lifetimes() {
    use pasu_events::{Kind, Run};
    if should_skip() {
        return;
    }
    let events = std::env::temp_dir().join("pasu-run-e2e/events.jsonl");
    fresh(&events);
    let mut first = pasu_run_recorded(&events, Some("run-a"), &["sleep", "1"])
        .spawn()
        .expect("spawn first");
    let mut second = pasu_run_recorded(&events, Some("run-b"), &["sleep", "1"])
        .spawn()
        .expect("spawn second");
    assert!(first.wait().expect("first").success());
    assert!(second.wait().expect("second").success());

    let written = events_in(&events);
    let launcher = written.iter().filter(|e| e.source == "pasu.run").count();
    assert_eq!(launcher, 4, "{written:?}");
    let run = |id: &str| {
        let of = |kind| {
            written
                .iter()
                .find(|e| e.kind == kind && e.claimed_run.as_deref() == Some(id))
                .unwrap_or_else(|| panic!("{id} has no {kind:?}"))
        };
        Run::from_launcher(of(Kind::RunStart), Some(of(Kind::RunEnd))).expect("a complete run")
    };
    let (a, b) = (run("run-a"), run("run-b"));
    assert_ne!(a.scope.cgroup, b.scope.cgroup);
    assert_eq!(a.scope.boot, b.scope.boot);
    // They overlapped: each started before the other ended.
    assert!(a.start_ns < b.end_ns.unwrap() && b.start_ns < a.end_ns.unwrap());
    // Both wrote to one file and share one chain.
    assert_chained(&events);

    // A third run later continues the same pair.
    let generation = chain_of(&events).generation;
    assert!(
        pasu_run_recorded(&events, Some("run-c"), &["true"])
            .status()
            .expect("third")
            .success()
    );
    assert_chained(&events);
    assert_eq!(chain_of(&events).generation, generation);
    let launcher =
        |events: &[pasu_events::Event]| events.iter().filter(|e| e.source == "pasu.run").count();
    assert_eq!(launcher(&events_in(&events)), launcher(&written) + 2);
}

/// A record file that already holds rows and has no companion, as an earlier
/// version left it, is not appended to: the run stops before the command.
#[test]
fn a_record_file_that_cannot_be_chained_fails_closed() {
    if should_skip() {
        return;
    }
    let dir = std::env::temp_dir().join("pasu-run-e2e");
    let events = dir.join("unchained.jsonl");
    fresh(&events);
    assert!(
        pasu_run_recorded(&events, Some("run-a"), &["true"])
            .status()
            .expect("first")
            .success()
    );
    assert_chained(&events);
    let marker = dir.join("should-not-exist-chain");

    // 1. The companion is gone.
    std::fs::remove_file(companion(&events)).expect("remove companion");
    // 2. A row was added behind the chain.
    // 3. The last row was cut.
    type Damage = fn(&std::path::Path);
    let later: [Damage; 2] = [
        |events| {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(events)
                .unwrap();
            file.write_all(b"{}\n").unwrap();
        },
        |events| {
            let data = std::fs::read(events).unwrap();
            std::fs::write(events, &data[..data.len() - 3]).unwrap();
        },
    ];
    let refuse = |events: &std::path::Path| {
        let _ = std::fs::remove_file(&marker);
        let before = (
            std::fs::read(events).ok(),
            std::fs::read(companion(events)).ok(),
        );
        let out = pasu_run_recorded(events, Some("run-b"), &["touch", marker.to_str().unwrap()])
            .output()
            .expect("spawn");
        assert!(!out.status.success());
        assert!(!marker.exists(), "the command must not start");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("pass a new path to --events"), "{stderr}");
        let after = (
            std::fs::read(events).ok(),
            std::fs::read(companion(events)).ok(),
        );
        assert_eq!(after, before, "a refused pair was changed");
    };
    refuse(&events);
    for damage in later {
        fresh(&events);
        assert!(
            pasu_run_recorded(&events, Some("run-a"), &["true"])
                .status()
                .expect("rewrite")
                .success()
        );
        damage(&events);
        refuse(&events);
    }
    // Only the header is left: the record file of an empty pair was removed.
    // With no row to contradict it, it would verify against a new file.
    let orphan = dir.join("orphan.jsonl");
    fresh(&orphan);
    assert!(
        pasu_run_recorded(&orphan, Some("run-a"), &["true"])
            .status()
            .expect("orphan")
            .success()
    );
    let header = pasu_integrity::header(&chain_of(&orphan).generation.expect("generation"));
    std::fs::remove_file(&orphan).expect("remove the record file");
    std::fs::write(companion(&orphan), &header).expect("leave the header");
    refuse(&orphan);
    assert!(!orphan.exists(), "a record file was made for a refused run");

    // A new path records again.
    let rotated = dir.join("rotated.jsonl");
    fresh(&rotated);
    assert!(
        pasu_run_recorded(&rotated, Some("run-b"), &["true"])
            .status()
            .expect("rotated")
            .success()
    );
    assert_chained(&rotated);
}

/// A command that leaves a process behind has not finished acting, so its run
/// must not be closed.
#[test]
fn a_run_with_a_process_left_behind_has_no_end_record() {
    use pasu_events::Kind;
    if should_skip() {
        return;
    }
    let events = std::env::temp_dir().join("pasu-run-e2e/events-open.jsonl");
    fresh(&events);
    let status = pasu_run_recorded(&events, None, &["bash", "-c", "sleep 3 & disown"])
        .status()
        .expect("spawn");
    assert!(status.success());

    let written = events_in(&events);
    assert_eq!(written[0].kind, Kind::RunStart);
    assert!(
        written.iter().all(|e| e.kind != Kind::RunEnd),
        "{written:?}"
    );
    assert!(!written[0].claimed_run.as_deref().unwrap_or("").is_empty());
}

/// An events file that cannot be opened stops the run before the command.
#[test]
fn an_unwritable_events_file_fails_closed() {
    if should_skip() {
        return;
    }
    let marker = std::env::temp_dir().join("pasu-run-e2e/should-not-exist-events");
    let _ = std::fs::remove_file(&marker);
    let status = pasu_run_recorded(
        std::path::Path::new("/nonexistent-dir/events.jsonl"),
        None,
        &["touch", marker.to_str().expect("utf8 path")],
    )
    .status()
    .expect("spawn");
    assert!(!status.success());
    assert!(!marker.exists(), "the command must not start");
}

/// Two guarded commands act at the same moment and contact the same
/// destination. Every kernel record must land in the run that made it.
#[test]
fn kernel_records_of_concurrent_runs_are_never_mixed() {
    use pasu_events::{Attribution, Kind, Quality, Run, Target, attribute};
    if should_skip() {
        return;
    }
    let events = std::env::temp_dir().join("pasu-run-e2e/events-kernel.jsonl");
    fresh(&events);
    // A closed loopback port: the attempt is observed without any network.
    let script = "sleep 0.3; (exec 3<>/dev/tcp/127.0.0.1/9) 2>/dev/null; /usr/bin/true";
    let mut first = pasu_run_recorded(&events, Some("run-a"), &["bash", "-c", script])
        .spawn()
        .expect("spawn first");
    let mut second = pasu_run_recorded(&events, Some("run-b"), &["bash", "-c", script])
        .spawn()
        .expect("spawn second");
    assert!(first.wait().expect("first").success());
    assert!(second.wait().expect("second").success());

    let written = events_in(&events);
    let run = |id: &str| {
        let of = |kind| {
            written
                .iter()
                .find(|e| e.kind == kind && e.claimed_run.as_deref() == Some(id))
                .unwrap_or_else(|| panic!("{id} has no {kind:?}"))
        };
        Run::from_launcher(of(Kind::RunStart), Some(of(Kind::RunEnd))).expect("a complete run")
    };
    let runs = [run("run-a"), run("run-b")];
    assert!(
        runs[0].start_ns < runs[1].end_ns.unwrap() && runs[1].start_ns < runs[0].end_ns.unwrap()
    );

    let kernel: Vec<_> = written.iter().filter(|e| e.source == "pasu.ebpf").collect();
    assert!(
        kernel.iter().all(|e| e.kind != Kind::Gap),
        "records were lost: {kernel:?}"
    );
    for id in ["run-a", "run-b"] {
        let own = runs.iter().find(|r| r.id == id).unwrap();
        let mine: Vec<_> = kernel
            .iter()
            .filter(|e| e.scope.as_ref() == Some(&own.scope))
            .collect();
        // Every record from this run's cgroup is confirmed as this run's.
        for event in &mine {
            assert_eq!(event.quality, Quality::Observed, "{event:?}");
            assert_eq!(
                attribute(event, &runs),
                Attribution::Confirmed(id),
                "{event:?}"
            );
        }
        let connects = mine
            .iter()
            .filter(|e| {
                e.kind == Kind::ConnectAttempt
                    && e.target
                        == Some(Target::Endpoint {
                            host: "127.0.0.1".into(),
                            port: 9,
                        })
            })
            .count();
        assert_eq!(connects, 1, "{id}: {mine:?}");
        let executed: Vec<_> = mine
            .iter()
            .filter(|e| e.kind == Kind::ProcessStart)
            .filter_map(|e| match &e.target {
                Some(Target::Path(path)) => Some((path.as_str(), e.parent.is_some())),
                _ => None,
            })
            .collect();
        // The command itself entered the cgroup after its fork, so the kernel
        // saw no parent. bash runs its last command in place, which keeps
        // that identity. What it forked inside the cgroup has a parent.
        let has = |name: &str, parent: bool| {
            executed
                .iter()
                .any(|(path, with_parent)| path.ends_with(name) && *with_parent == parent)
        };
        assert!(has("/bash", false), "{executed:?}");
        assert!(has("/true", false), "{executed:?}");
        assert!(has("/sleep", true), "{executed:?}");
    }
    // Nothing was bound to a cgroup that is not one of the two runs.
    assert!(kernel.iter().all(|e| {
        e.scope
            .as_ref()
            .is_none_or(|scope| runs.iter().any(|r| &r.scope == scope))
    })); // Launcher and kernel records of both runs are one chain.
    assert_chained(&events);
}

/// The guarded command inherits the run identifier, so the spans an agent
/// exports can be joined with what the kernel saw.
#[test]
fn the_command_inherits_the_run_as_a_resource_attribute() {
    if should_skip() {
        return;
    }
    let dir = std::env::temp_dir().join("pasu-run-e2e");
    let events = dir.join("events-otel.jsonl");
    let seen = dir.join("otel-env");
    fresh(&events);
    let _ = std::fs::remove_file(&seen);
    let script = format!(
        "printf %s \"$OTEL_RESOURCE_ATTRIBUTES\" > {}",
        seen.display()
    );
    let status = pasu_run_recorded(&events, Some("run-otel"), &["bash", "-c", &script])
        .env("OTEL_RESOURCE_ATTRIBUTES", "service.name=agent")
        .status()
        .expect("spawn");
    assert!(status.success());
    assert_eq!(
        std::fs::read_to_string(&seen).expect("the command wrote its environment"),
        "service.name=agent,pasu.run.id=run-otel"
    );

    // An identifier the attribute format cannot carry: the launcher keeps it
    // in its own records, and the command inherits no claim of another run.
    fresh(&events);
    let status = pasu_run_recorded(&events, Some("new run"), &["bash", "-c", &script])
        .env(
            "OTEL_RESOURCE_ATTRIBUTES",
            "service.name=agent,pasu.run.id=old",
        )
        .status()
        .expect("spawn");
    assert!(status.success());
    assert_eq!(
        std::fs::read_to_string(&seen).expect("the command wrote its environment"),
        "service.name=agent"
    );
    let start = events_in(&events)
        .into_iter()
        .find(|e| e.kind == pasu_events::Kind::RunStart)
        .expect("run start");
    assert_eq!(start.claimed_run.as_deref(), Some("new run"));
}

/// A dropped connection is stored in the journal, and the totals are reported
/// when the run ends.
#[cfg(feature = "journal")]
#[test]
fn a_kernel_drop_is_stored_in_the_journal() {
    if should_skip() {
        return;
    }
    let policy = write_policy("rules.yaml", POLICY);
    let journal = std::env::temp_dir().join("pasu-run-e2e/journal.db");
    let _ = std::fs::remove_file(&journal);
    let output = Command::new(PASU_BIN)
        .arg("run")
        .arg("--policy")
        .arg(&policy)
        .arg("--journal")
        .arg(&journal)
        .args(["--", "bash", "-c"])
        .arg(format!(
            "timeout 2 bash -c 'exec 3<>/dev/tcp/{DENIED_IP}/443'; true"
        ))
        .output()
        .expect("spawn pasu run");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let totals = stdout
        .lines()
        .find(|line| line.starts_with("journal stored "))
        .unwrap_or_else(|| panic!("no journal totals in: {stdout}"));
    assert_eq!(
        totals,
        "journal stored 1 decision(s) and 0 gap mark(s), lost 0"
    );
    assert!(journal.exists());

    // A datagram is refused and the command is gone at once, so the drop is
    // reported as the guard is told to stop. It is stored every time.
    for round in 0..10 {
        let _ = std::fs::remove_file(&journal);
        let output = Command::new(PASU_BIN)
            .arg("run")
            .arg("--policy")
            .arg(&policy)
            .arg("--journal")
            .arg(&journal)
            .args(["--", "bash", "-c"])
            .arg(format!("echo x > /dev/udp/{DENIED_IP}/53; true"))
            .output()
            .expect("spawn pasu run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("journal stored 1 decision(s) and 0 gap mark(s), lost 0"),
            "round {round}: {stdout}"
        );
    }

    // A path that cannot hold a journal stops the run before the command.
    let marker = std::env::temp_dir().join("pasu-run-e2e/should-not-exist-journal");
    let _ = std::fs::remove_file(&marker);
    let refused = Command::new(PASU_BIN)
        .arg("run")
        .arg("--policy")
        .arg(&policy)
        .arg("--journal")
        .arg(std::env::temp_dir())
        .args(["--", "touch"])
        .arg(&marker)
        .status()
        .expect("spawn pasu run");
    assert!(!refused.success());
    assert!(!marker.exists(), "the command must not start");
}

/// Only opens under a watched prefix are reported, with the path as written.
#[test]
fn opens_under_a_watched_path_are_recorded_and_others_are_not() {
    use pasu_events::{Attribution, Kind, Quality, Run, Target, attribute};
    if should_skip() {
        return;
    }
    let dir = std::env::temp_dir().join("pasu-run-e2e");
    let events = dir.join("events-files.jsonl");
    let secret = dir.join("watched/secret.txt");
    let other = dir.join("unwatched.txt");
    std::fs::create_dir_all(secret.parent().unwrap()).expect("create dir");
    std::fs::write(&secret, "synthetic").expect("write");
    std::fs::write(&other, "synthetic").expect("write");
    fresh(&events);
    let prefix = format!("{}/", secret.parent().unwrap().display());
    // The shell opens the redirect target itself, so the attempt on a missing
    // file reaches the kernel whatever `cat` does.
    let script = format!(
        "cat {} {} >/dev/null; (: < {}/missing) 2>/dev/null; true",
        other.display(),
        secret.display(),
        secret.parent().unwrap().display()
    );
    let policy = write_policy("rules.yaml", POLICY);
    let status = Command::new(PASU_BIN)
        .arg("run")
        .arg("--policy")
        .arg(&policy)
        .arg("--events")
        .arg(&events)
        .args(["--run-id", "run-files", "--watch-path", &prefix])
        .args(["--", "bash", "-c", &script])
        .status()
        .expect("spawn pasu run");
    assert!(status.success());

    let written = events_in(&events);
    let of = |kind| {
        written
            .iter()
            .find(|e| e.kind == kind)
            .expect("launcher record")
    };
    let run = Run::from_launcher(of(Kind::RunStart), Some(of(Kind::RunEnd))).expect("a run");
    let opened: Vec<_> = written
        .iter()
        .filter(|e| e.kind == Kind::FileAccess)
        .collect();
    let paths: Vec<_> = opened
        .iter()
        .filter_map(|e| match &e.target {
            Some(Target::Path(path)) => Some(path.clone()),
            _ => None,
        })
        .collect();
    // The attempt on a missing file is an attempt too. The unwatched file is absent.
    assert_eq!(
        paths,
        [secret.display().to_string(), format!("{prefix}missing")],
        "{written:?}"
    );
    for event in opened {
        assert_eq!(event.quality, Quality::Partial);
        assert_eq!(
            attribute(event, std::slice::from_ref(&run)),
            Attribution::Candidate("run-files")
        );
    }
    assert!(written.iter().all(|e| e.kind != Kind::Gap), "{written:?}");
}

/// A watch list the kernel cannot hold stops the run before the command.
#[test]
fn an_unusable_watch_path_fails_closed() {
    if should_skip() {
        return;
    }
    let policy = write_policy("rules.yaml", POLICY);
    let dir = std::env::temp_dir().join("pasu-run-e2e");
    let marker = dir.join("should-not-exist-watch");
    let _ = std::fs::remove_file(&marker);
    let status = Command::new(PASU_BIN)
        .arg("run")
        .arg("--policy")
        .arg(&policy)
        .arg("--events")
        .arg(dir.join("events-bad-watch.jsonl"))
        .args(["--watch-path", "relative/path"])
        .args(["--", "touch"])
        .arg(&marker)
        .status()
        .expect("spawn pasu run");
    assert!(!status.success());
    assert!(!marker.exists(), "the command must not start");
}

/// The record file is emptied while a run writes to it. The run stops
/// writing, says so once, and everything else goes on as it would have: the
/// command runs to its end and its exit status is the run's.
#[test]
fn a_record_file_shortened_during_a_run_stops_the_records_and_nothing_else() {
    if should_skip() {
        return;
    }
    let dir = std::env::temp_dir().join("pasu-run-e2e");
    let events = dir.join("shortened.jsonl");
    fresh(&events);
    let marker = dir.join("ran-to-the-end");
    let _ = std::fs::remove_file(&marker);
    // The start of `sh` is recorded while it runs. The file is emptied after
    // that row is written, or the row could follow an earlier length check.
    let script = format!(
        "sleep 0.5; : > {events}; /bin/true; /bin/true; /bin/true; touch {marker}; exit 7",
        events = events.display(),
        marker = marker.display()
    );
    let out = pasu_run_recorded(&events, Some("run-a"), &["sh", "-c", &script])
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(7), "the command's exit status");
    assert!(marker.exists(), "the command did not run to its end");
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Said once, whichever of the two moments the emptying fell in: before
    // the writer's check of the file, or between that check and its write.
    let reports = stderr
        .lines()
        .filter(|line| {
            line.contains("shorter than") || line.contains("changed while this run was writing")
        })
        .count();
    assert_eq!(reports, 1, "{stderr}");
    assert_eq!(
        stderr.matches("no longer written to").count(),
        0,
        "{stderr}"
    );
    let data = std::fs::read(&events).expect("events");
    let report = chain_of(&events);
    if data.is_empty() {
        // Before the check: nothing was appended to either file.
        assert!(matches!(
            report.finding,
            pasu_integrity::Finding::CompanionAhead { seq: 1 }
        ));
    } else {
        // Between the check and the write: the one row that was on its way
        // is there, with no entry of its own, and nothing after it. No lock
        // keeps out a program that takes none.
        assert!(
            stderr.contains("changed while this run was writing"),
            "{stderr}"
        );
        assert_eq!(data.iter().filter(|byte| **byte == b'\n').count(), 1);
    }
    // Either way the pair is never reported as intact.
    assert_ne!(report.finding, pasu_integrity::Finding::Intact);
}

/// Four runs start at once on a path that does not exist, and one of them is
/// killed while it runs. The others finish, and what all four wrote is one
/// pair that a reader can account for.
#[test]
fn four_runs_that_start_together_share_one_pair_when_one_is_killed() {
    if should_skip() {
        return;
    }
    let events = std::env::temp_dir().join("pasu-run-e2e/four.jsonl");
    fresh(&events);
    let ids = ["run-a", "run-b", "run-c", "run-d"];
    let mut runs: Vec<_> = ids
        .iter()
        .map(|id| {
            pasu_run_recorded(&events, Some(id), &["sleep", "1"])
                .spawn()
                .expect("spawn")
        })
        .collect();
    std::thread::sleep(std::time::Duration::from_millis(400));
    let mut killed = runs.pop().expect("four runs");
    killed.kill().expect("kill one run");
    let _ = killed.wait();
    for mut run in runs {
        assert!(run.wait().expect("wait").success());
    }

    // Where the kill landed decides which of two results this is. Both
    // are what the contract gives, and nothing else is.
    let report = chain_of(&events);
    // Whole rows only: a kill inside a write can leave the start of one.
    let written: Vec<pasu_events::Event> = std::fs::read_to_string(&events)
        .expect("read events")
        .lines()
        .filter_map(|line| pasu_events::Event::decode(line).ok())
        .collect();
    let rows = std::fs::read(&events)
        .expect("read")
        .iter()
        .filter(|byte| **byte == b'\n')
        .count() as u64;
    let of = |id: &str, kind| {
        written
            .iter()
            .filter(|e| e.kind == kind && e.claimed_run.as_deref() == Some(id))
            .count()
    };
    match report.finding {
        // Between two writes of the killed run: every row has its entry,
        // and every run that was not killed started and ended in the file.
        pasu_integrity::Finding::Intact => {
            assert_eq!(report.verified, rows);
            for id in &ids[..3] {
                let counts = (
                    of(id, pasu_events::Kind::RunStart),
                    of(id, pasu_events::Kind::RunEnd),
                );
                assert_eq!(counts, (1, 1), "{id}");
            }
        }
        // After its row and before the entry: that one row has no entry.
        // The other runs saw a pair that stopped matching and wrote nothing
        // after it, so no row follows the unchained one and none is lost
        // before it. Their commands still ran to the end, as checked above.
        pasu_integrity::Finding::DataAhead { .. } => {
            assert!(
                rows <= report.verified + 1,
                "rows were written past the break"
            );
            for id in &ids[..3] {
                assert!(of(id, pasu_events::Kind::RunStart) <= 1, "{id}");
                assert!(of(id, pasu_events::Kind::RunEnd) <= 1, "{id}");
            }
        }
        other => panic!("the pair does not verify: {other:?}"),
    }
}
