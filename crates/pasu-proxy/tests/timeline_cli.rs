//! `--timeline-report` is checked before anything listens.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_pasu-proxy");
/// Longer than any refusal takes, and short for a proxy that will not exit.
const WAIT: Duration = Duration::from_secs(10);

/// `(exited with success, stderr)`. A proxy still running after the wait
/// started up, which here is the failure: it is stopped and reported.
fn run(args: &[&str]) -> (bool, String) {
    use std::io::Read as _;
    let policy = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/production-rules.yaml");
    let mut child = Command::new(BIN)
        .args(["--policy", policy, "--upstream", "http://127.0.0.1:9"])
        .args(["--listen", "127.0.0.1:0"])
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if started.elapsed() > WAIT {
            child.kill().unwrap();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    match status {
        Some(status) => (status.success(), stderr),
        None => panic!("the proxy started instead of refusing: {stderr}"),
    }
}

#[test]
fn a_report_needs_the_ui_and_a_file_that_is_a_report() {
    let dir = std::env::temp_dir().join(format!("pasu-timeline-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let report = dir.join("report.json");
    let path = report.to_str().unwrap();
    std::fs::write(&report, r#"{"incidents":[]}"#).unwrap();

    // The run view is a page of the console: without the console, an error.
    let (ok, stderr) = run(&["--timeline-report", path]);
    assert!(!ok);
    assert!(stderr.contains("--ui"), "{stderr}");

    // A file that is missing or holds no report stops startup, and no
    // console address is printed: nothing listened.
    for content in [Some("{}"), Some("not json"), None] {
        match content {
            Some(text) => std::fs::write(&report, text).unwrap(),
            None => std::fs::remove_file(&report).unwrap(),
        }
        let (ok, stderr) = run(&["--ui", "127.0.0.1:0", "--timeline-report", path]);
        assert!(!ok, "{content:?}");
        assert!(stderr.contains("--timeline-report"), "{stderr}");
        assert!(!stderr.contains("approval UI on"), "{stderr}");
    }
    // A path that is a FIFO is refused too, and without waiting for a
    // writer: `run` fails a proxy that has not exited in time.
    #[cfg(unix)]
    {
        let made = Command::new("mkfifo").arg(&report).status().unwrap();
        assert!(made.success());
        let (ok, stderr) = run(&["--ui", "127.0.0.1:0", "--timeline-report", path]);
        assert!(!ok);
        assert!(stderr.contains("not a regular file"), "{stderr}");
        assert!(!stderr.contains("approval UI on"), "{stderr}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
