//! The launcher's own account of one run: when its cgroup began and when it
//! was empty again.
//!
//! Kernel records carry a cgroup id and a time, never a run. These two records
//! are what lets a reader bind them: every observation from this cgroup
//! between the start and the end belongs to this run, and none outside does.
//!
//! The records are trustworthy only because this process wrote them. Keep the
//! file where the guarded command cannot write: it runs as the same user.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::chain::ChainedFile;
use anyhow::Context as _;
use pasu_egress::guard::{OBS_CONNECT, OBS_EXEC, OBS_OPEN, ObsEvent, Observations};
use pasu_events::{Clock, Event, Process, Target, Time};
use pasu_observe::{Action, Host, Lifetimes, Observer, Raw};

const SOURCE: &str = "pasu.run";
const KERNEL_SOURCE: &str = "pasu.ebpf";
const MACHINE_ID: &str = "/etc/machine-id";
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";
const RANDOM_UUID: &str = "/proc/sys/kernel/random/uuid";
/// `SystemTime` is read in nanoseconds, but nothing promises that resolution.
const UNIX_PRECISION_NS: u64 = 1_000;

/// An open record file for one run.
pub struct RunLog {
    file: ChainedFile,
    observer: Observer,
    kernel: Observer,
    lifetimes: Lifetimes,
    sequence: u64,
    run: String,
    cgroup: u64,
    generation: u64,
}

/// A [`RunLog`] the guard can report kernel records to while the launcher
/// keeps it for the end record.
#[derive(Clone)]
pub struct SharedLog(Arc<Mutex<RunLog>>);

impl SharedLog {
    pub fn new(log: RunLog) -> Self {
        Self(Arc::new(Mutex::new(log)))
    }

    /// The run identifier written to the records.
    pub fn run(&self) -> Option<String> {
        self.0.lock().ok().map(|log| log.run().to_string())
    }

    /// Whether the record file stopped being written to, which was reported
    /// when it happened.
    pub fn stopped(&self) -> bool {
        self.0.lock().is_ok_and(|log| log.file.stopped())
    }

    /// See [`RunLog::end`].
    pub fn end(&self, cgroup_dir: &Path) -> anyhow::Result<bool> {
        let mut log = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("run log poisoned"))?;
        log.end(cgroup_dir)
    }
}

impl Observations for SharedLog {
    fn observed(&self, event: &ObsEvent) {
        let Ok(mut log) = self.0.lock() else {
            return;
        };
        // A pair that stopped is reported when it stops, not once per record.
        let stopped = log.file.stopped();
        if let (Err(e), false) = (log.observed(event), stopped) {
            eprintln!("pasu: a kernel record was not written: {e:#}");
        }
    }

    fn lost(&self, count: u64) {
        let Ok(mut log) = self.0.lock() else {
            return;
        };
        let stopped = log.file.stopped();
        if let (Err(e), false) = (log.lost(count), stopped) {
            eprintln!("pasu: {count} lost kernel record(s) were not reported: {e:#}");
        }
    }
}

/// The host record for one kernel record, or None for a kind this version
/// does not know.
fn raw(event: &ObsEvent, sequence: u64) -> Option<Raw> {
    let path = || {
        let len = (event.path_len as usize).min(event.path.len());
        let path = String::from_utf8_lossy(&event.path[..len]).into_owned();
        (!path.is_empty()).then_some(Target::Path(path))
    };
    let (action, target) = match event.kind {
        OBS_EXEC => (Action::Exec, path()),
        OBS_OPEN => (Action::FileAccess, path()),
        OBS_CONNECT => {
            let host = match event.family {
                4 => Ipv4Addr::new(event.addr[0], event.addr[1], event.addr[2], event.addr[3])
                    .to_string(),
                6 => Ipv6Addr::from(event.addr).to_string(),
                _ => return None,
            };
            let target = Target::Endpoint {
                host,
                port: event.port,
            };
            (Action::Connect, Some(target))
        }
        _ => return None,
    };
    Some(Raw {
        sequence,
        action,
        cgroup: event.cgroup,
        pid: event.pid,
        process_start_ns: (event.start_ns != 0).then_some(event.start_ns),
        parent: (event.ppid != 0 && event.parent_start_ns != 0).then_some(Process {
            pid: event.ppid,
            start_ns: event.parent_start_ns,
        }),
        target,
        at_ns: event.at_ns,
        // An open is reported by the path the process passed, before the
        // kernel resolved it. The file reached may differ.
        complete: event.kind != OBS_OPEN,
    })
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
        // Refused here, before the command exists, when the file and its
        // companion do not verify: see `chain`.
        let file = ChainedFile::open(path)?;
        let generation = boot_ns()?;
        let mut lifetimes = Lifetimes::default();
        lifetimes
            .open(cgroup, generation)
            .map_err(|e| anyhow::anyhow!("register the cgroup lifetime: {e}"))?;
        let mut log = Self {
            file,
            observer: Observer::new(SOURCE, host.clone()),
            kernel: Observer::new(KERNEL_SOURCE, host),
            lifetimes,
            sequence: 0,
            run,
            cgroup,
            generation,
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
    pub fn end(&mut self, cgroup_dir: &Path) -> anyhow::Result<bool> {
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

    /// Write one kernel record, bound to this run when its cgroup and time
    /// fall inside the run's lifetime.
    fn observed(&mut self, event: &ObsEvent) -> anyhow::Result<()> {
        self.sequence += 1;
        let Some(raw) = raw(event, self.sequence) else {
            return Ok(());
        };
        let record = self.kernel.observe(&raw, &self.lifetimes, unix_now());
        self.write(&record)
    }

    /// Write a gap for records the kernel could not store.
    fn lost(&mut self, count: u64) -> anyhow::Result<()> {
        self.sequence += 1;
        let now = boot_ns()?;
        let gap = self
            .kernel
            .lost(self.sequence, count, self.generation, now, unix_now());
        self.write(&gap)
    }

    fn write(&mut self, event: &Event) -> anyhow::Result<()> {
        event
            .validate()
            .map_err(|e| anyhow::anyhow!("run record: {e}"))?;
        let mut line = serde_json::to_string(event).context("encode run record")?;
        line.push('\n');
        self.file.append(line.as_bytes())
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
        let mut log = RunLog::start_on(&path, host(), "run-a".into(), &cgroup).unwrap();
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
        let mut log = RunLog::start_on(&path, host(), "run-b".into(), &cgroup).unwrap();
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
        let mut a = RunLog::start_on(&path, host(), "run-a".into(), &first).unwrap();
        let mut b = RunLog::start_on(&path, host(), "run-b".into(), &second).unwrap();
        b.end(&second).unwrap();
        a.end(&first).unwrap();

        let written = records(&path);
        assert_eq!(written.len(), 4);
        assert_ne!(written[0].scope, written[1].scope);
        let ids: std::collections::BTreeSet<_> = written.iter().map(|e| e.id.clone()).collect();
        assert_eq!(ids.len(), 4);
    }

    fn kernel(kind: u8, cgroup: u64, at_ns: u64) -> ObsEvent {
        let mut path = [0u8; 256];
        path[..13].copy_from_slice(b"/usr/bin/curl");
        ObsEvent {
            kind,
            family: 4,
            port: 443,
            pid: 700,
            ppid: 650,
            path_len: 13,
            cgroup,
            at_ns,
            start_ns: at_ns,
            parent_start_ns: at_ns - 1,
            addr: [203, 0, 113, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            path,
        }
    }

    #[test]
    fn kernel_records_are_bound_to_the_run_only_inside_its_cgroup_and_lifetime() {
        use pasu_events::{Attribution, Quality, attribute};
        let cgroup = fake_cgroup("kernel", "");
        let path = cgroup.join("events.jsonl");
        let log = SharedLog::new(RunLog::start_on(&path, host(), "run-k".into(), &cgroup).unwrap());
        let id = std::fs::metadata(&cgroup).unwrap().ino();
        let now = boot_ns().unwrap();

        log.observed(&kernel(OBS_EXEC, id, now));
        log.observed(&kernel(OBS_CONNECT, id, now + 1));
        log.observed(&kernel(OBS_CONNECT, id + 1, now + 2)); // another cgroup
        log.observed(&kernel(OBS_CONNECT, id, 5)); // before the run began
        log.observed(&kernel(99, id, now + 3)); // unknown kind: skipped
        log.observed(&kernel(OBS_OPEN, id, now + 4));
        log.lost(7);
        assert!(log.end(&cgroup).unwrap());

        let written = records(&path);
        assert_eq!(written.len(), 8, "{written:?}");
        let run = Run::from_launcher(&written[0], written.last()).unwrap();
        let runs = [run];
        assert_eq!(written[1].kind, Kind::ProcessStart);
        assert_eq!(
            written[1].target,
            Some(Target::Path("/usr/bin/curl".into()))
        );
        assert_eq!(written[1].parent.map(|p| p.pid), Some(650));
        assert_eq!(
            attribute(&written[1], &runs),
            Attribution::Confirmed("run-k")
        );
        assert_eq!(
            written[2].target,
            Some(Target::Endpoint {
                host: "203.0.113.9".into(),
                port: 443
            })
        );
        assert_eq!(
            attribute(&written[2], &runs),
            Attribution::Confirmed("run-k")
        );
        for stray in [&written[3], &written[4]] {
            assert_eq!(stray.quality, Quality::Unknown);
            assert!(stray.scope.is_none());
            assert_eq!(attribute(stray, &runs), Attribution::Unknown);
        }
        // A file open names the path as written, so it is only a candidate.
        assert_eq!(written[5].kind, Kind::FileAccess);
        assert_eq!(written[5].quality, Quality::Partial);
        assert_eq!(
            written[5].target,
            Some(Target::Path("/usr/bin/curl".into()))
        );
        assert_eq!(
            attribute(&written[5], &runs),
            Attribution::Candidate("run-k")
        );
        assert_eq!(written[6].kind, Kind::Gap);
        assert_eq!(written[6].evidence, "lost:7");
        let ids: std::collections::BTreeSet<_> = written.iter().map(|e| e.id.clone()).collect();
        assert_eq!(ids.len(), 8);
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
