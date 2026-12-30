//! Turn records from a host into `pasu-events` observations.
//!
//! A host reads the kernel and supplies [`Raw`] records. A launcher supplies
//! the lifetime of each sandbox cgroup. This crate binds a record to a
//! lifetime only when one contains it, and builds the launcher's
//! start and end records. It performs no I/O.
//!
//! A cgroup id returns after its directory is removed, so the id alone cannot
//! name a run. The generation is the boot-clock time at which the launcher
//! created the cgroup: unique for that id within one boot, and needing no
//! state that a restarted launcher could lose.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod genai;

use std::collections::BTreeMap;

use pasu_events::{Clock, Event, Kind, Process, Quality, Scope, Target, Time, VERSION};

/// The machine and boot every record of one host shares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    /// A stable machine identity, such as the contents of `/etc/machine-id`.
    pub host: String,
    /// The identity of this boot. Boot-clock times compare only within it.
    pub boot: String,
}

/// What the kernel saw a process do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// A program was executed.
    Exec,
    /// A watched path was opened.
    FileAccess,
    /// A connection was attempted, whether or not the guard allowed it.
    Connect,
}

/// One record as the host read it, before any run is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raw {
    /// Position in the host's stream since the host started reading. With
    /// the time and process id it identifies the record within one boot.
    pub sequence: u64,
    /// What happened.
    pub action: Action,
    /// The cgroup id of the acting process.
    pub cgroup: u64,
    /// The process id as the host sees it.
    pub pid: u32,
    /// Boot-clock time the process started, when the host tracked it.
    pub process_start_ns: Option<u64>,
    /// The process that started this one, when the host tracked it.
    pub parent: Option<Process>,
    /// The executable, the opened path or the destination.
    pub target: Option<Target>,
    /// Boot-clock time of the action.
    pub at_ns: u64,
    /// False when the host knows the record may be incomplete, as with a
    /// path read from a system call argument.
    pub complete: bool,
}

/// A lifetime could not be registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The cgroup still has an open lifetime, or the new one starts inside
    /// an earlier one.
    Overlap,
    /// No open lifetime has this cgroup and generation.
    NotOpen,
    /// The end is not after the start.
    EndsBeforeStart,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Overlap => "the cgroup already has a lifetime at that time",
            Self::NotOpen => "no open lifetime has this cgroup and generation",
            Self::EndsBeforeStart => "a lifetime must end after it starts",
        })
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy)]
struct Window {
    start_ns: u64,
    end_ns: Option<u64>,
}

/// The lifetimes of sandbox cgroups, as the launcher reported them.
#[derive(Debug, Default)]
pub struct Lifetimes {
    by_cgroup: BTreeMap<u64, Vec<Window>>,
}

impl Lifetimes {
    /// Register a cgroup created at `start_ns` and return its generation.
    /// Call before the first process enters it.
    ///
    /// # Errors
    /// When the cgroup's previous lifetime is still open or has not ended
    /// before `start_ns`.
    pub fn open(&mut self, cgroup: u64, start_ns: u64) -> Result<u64, Error> {
        let windows = self.by_cgroup.entry(cgroup).or_default();
        if let Some(last) = windows.last() {
            if last.end_ns.is_none_or(|end| start_ns < end) {
                return Err(Error::Overlap);
            }
        }
        windows.push(Window {
            start_ns,
            end_ns: None,
        });
        Ok(start_ns)
    }

    /// Record that the cgroup was empty and removed at `end_ns`.
    ///
    /// # Errors
    /// When the lifetime is unknown, already closed, or would end before it
    /// starts.
    pub fn close(&mut self, cgroup: u64, generation: u64, end_ns: u64) -> Result<(), Error> {
        let window = self
            .by_cgroup
            .get_mut(&cgroup)
            .and_then(|windows| windows.iter_mut().find(|w| w.start_ns == generation))
            .filter(|w| w.end_ns.is_none())
            .ok_or(Error::NotOpen)?;
        if end_ns <= window.start_ns {
            return Err(Error::EndsBeforeStart);
        }
        window.end_ns = Some(end_ns);
        Ok(())
    }

    /// The generation whose lifetime contains `at_ns`. Lifetimes of one
    /// cgroup never overlap, so at most one does. A time before the first
    /// lifetime or between two is in none.
    #[must_use]
    pub fn generation(&self, cgroup: u64, at_ns: u64) -> Option<u64> {
        self.by_cgroup
            .get(&cgroup)?
            .iter()
            .find(|w| w.start_ns <= at_ns && w.end_ns.is_none_or(|end| at_ns < end))
            .map(|w| w.start_ns)
    }
}

/// Builds observations for one source on one host.
#[derive(Debug)]
pub struct Observer {
    source: String,
    host: Host,
}

impl Observer {
    /// `source` is the namespace the adapter assigns to this stream, such as
    /// `pasu.ebpf`. Never take it from the records themselves.
    #[must_use]
    pub fn new(source: impl Into<String>, host: Host) -> Self {
        Self {
            source: source.into(),
            host,
        }
    }

    fn scope(&self, cgroup: u64, generation: u64) -> Scope {
        Scope {
            host: self.host.host.clone(),
            boot: self.host.boot.clone(),
            cgroup,
            generation,
        }
    }

    fn event(&self, id: String, kind: Kind, at_ns: u64, collected: Time) -> Event {
        Event {
            version: VERSION,
            source: self.source.clone(),
            evidence: format!("{}:{id}", self.source),
            id,
            occurred: boot(at_ns, 1),
            collected,
            quality: Quality::Observed,
            kind,
            scope: None,
            process: None,
            claimed_run: None,
            verdict: None,
            parent: None,
            target: None,
            cause: None,
            approval: None,
            evidence_quality: None,
            view: None,
            authorization: None,
            revokes: None,
        }
    }

    /// The observation for one host record.
    ///
    /// The scope is set only when one registered lifetime contains the
    /// record. Otherwise the record keeps no scope and unknown quality, so no
    /// run can claim it.
    #[must_use]
    pub fn observe(&self, raw: &Raw, lifetimes: &Lifetimes, collected: Time) -> Event {
        let (kind, name) = match raw.action {
            Action::Exec => (Kind::ProcessStart, "exec"),
            Action::FileAccess => (Kind::FileAccess, "file"),
            Action::Connect => (Kind::ConnectAttempt, "connect"),
        };
        // A restarted host counts from zero again, so the sequence alone
        // would repeat. The time and process id keep the identity unique.
        let id = format!(
            "{}:{name}:{}:{}:{}",
            self.host.boot, raw.at_ns, raw.pid, raw.sequence
        );
        let mut event = self.event(id, kind, raw.at_ns, collected);
        let Some(generation) = lifetimes.generation(raw.cgroup, raw.at_ns) else {
            event.quality = Quality::Unknown;
            return event;
        };
        event.scope = Some(self.scope(raw.cgroup, generation));
        // A start time after the action would name a different process.
        let start = raw.process_start_ns.filter(|start| *start <= raw.at_ns);
        match start {
            Some(start_ns) if raw.pid != 0 => {
                event.process = Some(Process {
                    pid: raw.pid,
                    start_ns,
                });
                // A parent that started after its child is not its parent.
                event.parent = raw
                    .parent
                    .filter(|parent| parent.pid != 0 && parent.start_ns <= start_ns);
            }
            _ => event.quality = Quality::Partial,
        }
        event.target = raw.target.clone();
        if event.validate().is_err() {
            // A path the contract refuses is dropped, and the record says so.
            event.target = None;
            event.quality = Quality::Partial;
        }
        if !raw.complete {
            event.quality = Quality::Partial;
        }
        event
    }

    /// A gap record for `count` records the host lost between two boot-clock
    /// times. It names no cgroup: the lost records could belong to any.
    ///
    /// `sequence` restarts with every reader, so the identifier also carries
    /// the start of the interval. Two readers on one boot then never share
    /// an identifier, and the same gap read again keeps its own.
    #[must_use]
    pub fn lost(
        &self,
        sequence: u64,
        count: u64,
        from_ns: u64,
        to_ns: u64,
        collected: Time,
    ) -> Event {
        let id = format!("{}:gap:{from_ns}:{sequence}", self.host.boot);
        let mut event = self.event(id, Kind::Gap, from_ns, collected);
        event.occurred = boot(from_ns, to_ns.saturating_sub(from_ns).max(1));
        event.quality = Quality::Unknown;
        event.evidence = format!("lost:{count}");
        event
    }

    /// The launcher's record that `run` started in a cgroup. Take
    /// `generation` from [`Lifetimes::open`].
    #[must_use]
    pub fn run_start(&self, run: &str, cgroup: u64, generation: u64, collected: Time) -> Event {
        self.launcher(
            Kind::RunStart,
            "start",
            run,
            cgroup,
            generation,
            generation,
            collected,
        )
    }

    /// The launcher's record that the cgroup was empty at `end_ns`.
    #[must_use]
    pub fn run_end(
        &self,
        run: &str,
        cgroup: u64,
        generation: u64,
        end_ns: u64,
        collected: Time,
    ) -> Event {
        self.launcher(
            Kind::RunEnd,
            "end",
            run,
            cgroup,
            generation,
            end_ns,
            collected,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn launcher(
        &self,
        kind: Kind,
        name: &str,
        run: &str,
        cgroup: u64,
        generation: u64,
        at_ns: u64,
        collected: Time,
    ) -> Event {
        let id = format!("{}:{cgroup}:{generation}:{name}", self.host.boot);
        let mut event = self.event(id, kind, at_ns, collected);
        event.scope = Some(self.scope(cgroup, generation));
        event.claimed_run = Some(run.to_string());
        event
    }
}

fn boot(ns: u64, precision_ns: u64) -> Time {
    Time {
        clock: Clock::Boot,
        ns,
        precision_ns,
    }
}
