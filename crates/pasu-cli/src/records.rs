//! The launcher's own account of one run: when its cgroup began and when it
//! was empty again.
//!
//! Kernel records carry a cgroup id and a time, never a run. These two records
//! are what lets a reader bind them: every observation from this cgroup
//! between the start and the end belongs to this run, and none outside does.
//!
//! The records are trustworthy only because this process wrote them. Keep the
//! file where the guarded command cannot write: it runs as the same user.

use std::fs::File;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use pasu_events::{Clock, Event, Time};
use pasu_observe::{Host, Observer};

const SOURCE: &str = "pasu.run";
const MACHINE_ID: &str = "/etc/machine-id";
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";
const RANDOM_UUID: &str = "/proc/sys/kernel/random/uuid";
/// `SystemTime` is read in nanoseconds, but nothing promises that resolution.
const UNIX_PRECISION_NS: u64 = 1_000;

/// An open record file for one run.
pub struct RunLog {
    file: File,
    observer: Observer,
    run: String,
    cgroup: u64,
    generation: u64,
}

impl RunLog {
    /// Write the start record for the cgroup at `cgroup_dir`. Call after the
    /// cgroup exists and before anything enters it.
    pub fn start(path: &Path, run: Option<String>, cgroup_dir: &Path) -> anyhow::Result<Self> {
        let host = Host {
            host: read_id(Path::new(MACHINE_ID))?,
            boot: read_id(Path::new(BOOT_ID))?,
        };
        let run = match run {
            Some(run) => run,
            None => read_id(Path::new(RANDOM_UUID))?,
        };
        Self::start_on(path, host, run, cgroup_dir)
    }

    fn start_on(path: &Path, host: Host, run: String, cgroup_dir: &Path) -> anyhow::Result<Self> {
        // The kernel reports a cgroup by the inode of its directory.
        let cgroup = std::fs::metadata(cgroup_dir)
            .with_context(|| format!("stat cgroup {}", cgroup_dir.display()))?
            .ino();
        let file = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("open events file {}", path.display()))?;
        let mut log = Self {
            file,
            observer: Observer::new(SOURCE, host),
            run,
            cgroup,
            generation: boot_ns()?,
        };
        let start = log
            .observer
            .run_start(&log.run, log.cgroup, log.generation, unix_now());
        log.write(&start)?;
        Ok(log)
    }

    /// The run identifier written to the records.
    pub fn run(&self) -> &str {
        &self.run
    }

    /// Write the end record if the cgroup is empty, and say whether it was.
    ///
    /// A process left behind may still act, so its run has no end: a reader
    /// then keeps later observations as candidates instead of losing them.
    pub fn end(mut self, cgroup_dir: &Path) -> anyhow::Result<bool> {
        let procs = cgroup_dir.join("cgroup.procs");
        let left =
            std::fs::read_to_string(&procs).with_context(|| format!("read {}", procs.display()))?;
        if !left.trim().is_empty() {
            return Ok(false);
        }
        let end = self.observer.run_end(
            &self.run,
            self.cgroup,
            self.generation,
            boot_ns()?,
            unix_now(),
        );
        self.write(&end)?;
        Ok(true)
    }

    fn write(&mut self, event: &Event) -> anyhow::Result<()> {
        event
            .validate()
            .map_err(|e| anyhow::anyhow!("run record: {e}"))?;
        let mut line = serde_json::to_string(event).context("encode run record")?;
        line.push('\n');
        self.file
            .write_all(line.as_bytes())
            .context("write run record")?;
        self.file.sync_data().context("flush run record")
    }
}

fn read_id(path: &Path) -> anyhow::Result<String> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let id = text.trim();
    anyhow::ensure!(!id.is_empty(), "{} is empty", path.display());
    Ok(id.to_string())
}

fn unix_now() -> Time {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX / 2));
    Time {
        clock: Clock::Unix,
        ns,
        precision_ns: UNIX_PRECISION_NS,
    }
}

/// Nanoseconds since boot, counting time suspended: the clock the kernel
/// stamps its records with.
fn boot_ns() -> anyhow::Result<u64> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid, writable timespec for the duration of the call.
    #[allow(unsafe_code)]
    let failed = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut now) } != 0;
    anyhow::ensure!(!failed, "read the boot clock");
    let seconds = u64::try_from(now.tv_sec).context("boot clock")?;
    let nanos = u64::try_from(now.tv_nsec).context("boot clock")?;
    Ok(seconds * 1_000_000_000 + nanos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pasu_events::{Kind, Run};

    fn host() -> Host {
        Host {
            host: "machine-1".into(),
            boot: "boot-7".into(),
        }
    }

    /// A directory standing in for a cgroup: it has an inode and a member list.
    fn fake_cgroup(name: &str, procs: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("pasu-records-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cgroup.procs"), procs).unwrap();
        dir
    }

    fn records(path: &Path) -> Vec<Event> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| Event::decode(line).unwrap())
            .collect()
    }

    #[test]
    fn an_empty_cgroup_gets_a_start_and_an_end_that_form_one_run() {
        let cgroup = fake_cgroup("closed", "");
        let path = cgroup.join("events.jsonl");
        let log = RunLog::start_on(&path, host(), "run-a".into(), &cgroup).unwrap();
        assert_eq!(
            records(&path).len(),
            1,
            "the start is on disk before the command"
        );
        assert!(log.end(&cgroup).unwrap());

        let written = records(&path);
        assert_eq!(written[0].kind, Kind::RunStart);
        assert_eq!(written[1].kind, Kind::RunEnd);
        let run = Run::from_launcher(&written[0], Some(&written[1])).unwrap();
        assert_eq!(run.id, "run-a");
        assert_eq!(run.scope.cgroup, std::fs::metadata(&cgroup).unwrap().ino());
        assert_eq!(run.scope.generation, run.start_ns);
        assert!(run.end_ns.unwrap() > run.start_ns);
    }

    #[test]
    fn a_cgroup_with_a_process_left_behind_gets_no_end() {
        let cgroup = fake_cgroup("open", "4242\n");
        let path = cgroup.join("events.jsonl");
        let log = RunLog::start_on(&path, host(), "run-b".into(), &cgroup).unwrap();
        assert!(!log.end(&cgroup).unwrap());

        let written = records(&path);
        assert_eq!(written.len(), 1);
        assert!(
            Run::from_launcher(&written[0], None)
                .unwrap()
                .end_ns
                .is_none()
        );
    }

    #[test]
    fn two_runs_share_a_file_without_sharing_a_scope() {
        let first = fake_cgroup("first", "");
        let second = fake_cgroup("second", "");
        let path = first.join("events.jsonl");
        let a = RunLog::start_on(&path, host(), "run-a".into(), &first).unwrap();
        let b = RunLog::start_on(&path, host(), "run-b".into(), &second).unwrap();
        b.end(&second).unwrap();
        a.end(&first).unwrap();

        let written = records(&path);
        assert_eq!(written.len(), 4);
        assert_ne!(written[0].scope, written[1].scope);
        let ids: std::collections::BTreeSet<_> = written.iter().map(|e| e.id.clone()).collect();
        assert_eq!(ids.len(), 4);
    }

    #[test]
    fn an_unwritable_file_or_a_missing_cgroup_is_an_error_before_the_command() {
        let cgroup = fake_cgroup("errors", "");
        assert!(RunLog::start_on(&cgroup, host(), "run".into(), &cgroup).is_err());
        let missing = cgroup.join("missing");
        assert!(RunLog::start_on(&cgroup.join("e.jsonl"), host(), "run".into(), &missing).is_err());
        assert!(
            read_id(&cgroup.join("cgroup.procs")).is_err(),
            "an empty id is refused"
        );
    }

    #[test]
    fn the_host_supplies_its_identity_and_a_run_id() {
        let cgroup = fake_cgroup("real", "");
        let path = cgroup.join("events.jsonl");
        let log = RunLog::start(&path, None, &cgroup).unwrap();
        assert!(!log.run().is_empty());
        let start = &records(&path)[0];
        let scope = start.scope.as_ref().unwrap();
        assert!(!scope.host.is_empty() && !scope.boot.is_empty());
        assert_eq!(start.claimed_run.as_deref(), Some(log.run()));
    }
}
