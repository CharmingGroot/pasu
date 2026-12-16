//! Observation of the guarded cgroup: attaching the programs, checking the
//! watched paths, and reading what the kernel recorded and what it lost.
//!
//! Observation decides nothing. It is attached after the egress filter and a
//! failure here never loosens that filter.

use std::sync::Arc;

use anyhow::Context as _;
use aya::maps::{Array, MapData, PerCpuArray, RingBuf};
use aya::programs::{CgroupSockAddr, RawTracePoint, TracePoint, links::CgroupAttachMode};
use pasu_ebpf_common::{
    CFG_CGROUP, CFG_EXEC_FILENAME, CFG_FORK_CHILD_PID, CFG_NR_OPENAT, CFG_NR_OPENAT2,
    CFG_REGS_ARG1, CFG_REGS_NR, ObsEvent, WATCH_PATHS_MAX, WATCH_PREFIX_MAX, WatchPath,
};

use super::GuardConfig;

/// Receives what the kernel saw processes in the guarded cgroup do.
///
/// Observation decides nothing. A record that is lost or arrives late never
/// changes what the guard allows.
pub trait Observations: Send + Sync {
    /// One record, in the order the kernel wrote it.
    fn observed(&self, event: &ObsEvent);
    /// The kernel could not store this many records since the last call.
    fn lost(&self, count: u64);
}

const TRACEFS: [&str; 2] = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"];

/// The byte offset of `field` in a tracepoint record, from its tracefs
/// `format` text. Layouts differ between kernel versions.
fn field_offset(format: &str, field: &str) -> Option<u64> {
    let line = format.lines().find(|line| {
        line.split(';')
            .next()
            .is_some_and(|declaration| declaration.trim_end().ends_with(&format!(" {field}")))
    })?;
    let offset = line
        .split(';')
        .find_map(|part| part.trim().strip_prefix("offset:"))?;
    offset.trim().parse().ok().filter(|offset| *offset != 0)
}

fn tracepoint_offset(category: &str, event: &str, field: &str) -> anyhow::Result<u64> {
    for root in TRACEFS {
        let path = format!("{root}/events/{category}/{event}/format");
        if let Ok(text) = std::fs::read_to_string(&path) {
            return field_offset(&text, field)
                .with_context(|| format!("no field `{field}` in {path}"));
        }
    }
    anyhow::bail!("cannot read the format of {category}/{event} from tracefs")
}

/// Load and attach the observation programs for the cgroup at `cfg.cgroup_path`.
pub(super) fn attach_observation(ebpf: &mut aya::Ebpf, cfg: &GuardConfig) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    // The kernel names a cgroup by the inode of its directory.
    let cgroup_id = std::fs::metadata(&cfg.cgroup_path)
        .with_context(|| format!("stat {}", cfg.cgroup_path.display()))?
        .ino();
    let mut config: Array<_, u64> = Array::try_from(
        ebpf.map_mut("OBS_CONFIG")
            .context("OBS_CONFIG map not found")?,
    )?;
    config.set(CFG_CGROUP, cgroup_id, 0)?;
    config.set(
        CFG_FORK_CHILD_PID,
        tracepoint_offset("sched", "sched_process_fork", "child_pid")?,
        0,
    )?;
    config.set(
        CFG_EXEC_FILENAME,
        tracepoint_offset("sched", "sched_process_exec", "filename")?,
        0,
    )?;

    for (program, event) in [
        ("pasu_fork", "sched_process_fork"),
        ("pasu_exec", "sched_process_exec"),
    ] {
        let tracepoint: &mut TracePoint = ebpf
            .program_mut(program)
            .with_context(|| format!("program {program} not found"))?
            .try_into()?;
        tracepoint.load()?;
        tracepoint.attach("sched", event)?;
    }
    attach_file_observation(ebpf, &cfg.watch_paths)?;
    for program in ["pasu_connect4", "pasu_connect6"] {
        let cgroup = std::fs::File::open(&cfg.cgroup_path)
            .with_context(|| format!("{}", cfg.cgroup_path.display()))?;
        let connect: &mut CgroupSockAddr = ebpf
            .program_mut(program)
            .with_context(|| format!("program {program} not found"))?
            .try_into()?;
        connect.load()?;
        connect.attach(cgroup, CgroupAttachMode::default())?;
    }
    Ok(())
}

/// The watch list as the kernel program reads it.
///
/// A prefix the kernel cannot hold is an error: a path the operator asked to
/// watch and that silently is not watched would be reported as never opened.
fn watch_list(paths: &[String]) -> anyhow::Result<Vec<WatchPath>> {
    anyhow::ensure!(
        paths.len() <= WATCH_PATHS_MAX as usize,
        "at most {WATCH_PATHS_MAX} paths can be watched"
    );
    paths
        .iter()
        .map(|path| {
            let bytes = path.as_bytes();
            anyhow::ensure!(
                path.starts_with('/'),
                "watched path `{path}` is not absolute"
            );
            anyhow::ensure!(
                bytes.len() <= WATCH_PREFIX_MAX,
                "watched path `{path}` is longer than {WATCH_PREFIX_MAX} bytes"
            );
            let mut prefix = [0u8; WATCH_PREFIX_MAX];
            prefix[..bytes.len()].copy_from_slice(bytes);
            Ok(WatchPath {
                len: bytes.len() as u32,
                prefix,
            })
        })
        .collect()
}

/// Where the saved user registers keep the system call number and the second
/// system call argument, in bytes. The layout is part of each architecture's
/// user ABI. The number is read as 32 bits.
fn saved_registers() -> anyhow::Result<(u64, u64)> {
    if cfg!(all(target_arch = "x86_64", target_endian = "little")) {
        // struct pt_regs: orig_ax, si.
        Ok((120, 104))
    } else if cfg!(all(target_arch = "aarch64", target_endian = "little")) {
        // struct pt_regs: syscallno after the 272 bytes of user_pt_regs and
        // orig_x0, regs[1].
        Ok((280, 8))
    } else {
        anyhow::bail!("watching file opens is not supported on this architecture")
    }
}

/// Report opens under the watched prefixes. Nothing attaches for an empty list.
fn attach_file_observation(ebpf: &mut aya::Ebpf, paths: &[String]) -> anyhow::Result<()> {
    let list = watch_list(paths)?;
    if list.is_empty() {
        return Ok(());
    }
    let mut watched: Array<_, WatchPath> = Array::try_from(
        ebpf.map_mut("WATCH_PATHS")
            .context("WATCH_PATHS map not found")?,
    )?;
    for (slot, entry) in list.iter().enumerate() {
        watched.set(slot as u32, *entry, 0)?;
    }
    let (regs_nr, regs_arg1) = saved_registers()?;
    let mut config: Array<_, u64> = Array::try_from(
        ebpf.map_mut("OBS_CONFIG")
            .context("OBS_CONFIG map not found")?,
    )?;
    // Stored plus one: an unset slot is zero and matches nothing.
    for (slot, value) in [
        (CFG_NR_OPENAT, libc::SYS_openat as u64),
        (CFG_NR_OPENAT2, libc::SYS_openat2 as u64),
        (CFG_REGS_NR, regs_nr),
        (CFG_REGS_ARG1, regs_arg1),
    ] {
        config.set(slot, value + 1, 0)?;
    }
    let exit: &mut RawTracePoint = ebpf
        .program_mut("pasu_sys_exit")
        .context("program pasu_sys_exit not found")?
        .try_into()?;
    exit.load()?;
    exit.attach("sys_exit")?;
    Ok(())
}

/// The kernel's count of records it could not store, and who to tell.
pub(super) struct Losses {
    pub(super) counter: Option<PerCpuArray<MapData, u64>>,
    pub(super) reported: u64,
    pub(super) sink: Arc<dyn Observations>,
}

impl Losses {
    pub(super) fn report(&mut self) {
        let total = self
            .counter
            .as_ref()
            .and_then(|map| map.get(&0, 0).ok())
            .map_or(0, |per_cpu| per_cpu.iter().sum::<u64>());
        if total > self.reported {
            self.sink.lost(total - self.reported);
            self.reported = total;
        }
    }
}

/// Hand every waiting record to the sink.
pub(super) fn drain_observed(ring: &mut RingBuf<MapData>, sink: &dyn Observations) {
    while let Some(item) = ring.next() {
        if item.len() >= core::mem::size_of::<ObsEvent>() {
            // SAFETY: the length was checked and ObsEvent is repr(C) plain
            // data, so the bytes the kernel wrote can be read as one.
            // read_unaligned handles alignment.
            let event: ObsEvent = unsafe { core::ptr::read_unaligned(item.as_ptr().cast()) };
            sink.observed(&event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{field_offset, watch_list};

    #[test]
    fn the_watch_list_refuses_what_the_kernel_cannot_hold() {
        let ok = watch_list(&["/etc/shadow".into(), "/home/agent/.ssh/".into()]).unwrap();
        assert_eq!(ok[0].len, 11);
        assert_eq!(&ok[0].prefix[..11], b"/etc/shadow");
        assert!(watch_list(&[]).unwrap().is_empty());
        assert!(watch_list(&["etc/shadow".into()]).is_err(), "relative");
        assert!(
            watch_list(&[format!("/{}", "a".repeat(60))]).is_err(),
            "too long"
        );
        assert!(watch_list(&vec!["/a".to_string(); 9]).is_err(), "too many");
    }

    #[test]
    fn the_openat_filename_offset_is_read_from_the_format() {
        let format = "\tfield:int __syscall_nr;\toffset:8;\tsize:4;\tsigned:1;\n\
\tfield:int dfd;\toffset:16;\tsize:8;\tsigned:0;\n\
\tfield:const char * filename;\toffset:24;\tsize:8;\tsigned:0;\n";
        assert_eq!(field_offset(format, "filename"), Some(24));
    }

    const OLD: &str = "\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;\n\
\tfield:char parent_comm[16];\toffset:8;\tsize:16;\tsigned:0;\n\
\tfield:pid_t parent_pid;\toffset:24;\tsize:4;\tsigned:1;\n\
\tfield:char child_comm[16];\toffset:28;\tsize:16;\tsigned:0;\n\
\tfield:pid_t child_pid;\toffset:44;\tsize:4;\tsigned:1;\n";
    const NEW: &str = "\tfield:__data_loc char[] parent_comm;\toffset:8;\tsize:4;\tsigned:0;\n\
\tfield:pid_t parent_pid;\toffset:12;\tsize:4;\tsigned:1;\n\
\tfield:__data_loc char[] child_comm;\toffset:16;\tsize:4;\tsigned:0;\n\
\tfield:pid_t child_pid;\toffset:20;\tsize:4;\tsigned:1;\n";

    #[test]
    fn the_child_pid_offset_follows_the_kernel_layout() {
        assert_eq!(field_offset(OLD, "child_pid"), Some(44));
        assert_eq!(field_offset(NEW, "child_pid"), Some(20));
        assert_eq!(field_offset(NEW, "parent_pid"), Some(12));
    }

    #[test]
    fn a_missing_or_similar_field_is_not_matched() {
        assert_eq!(field_offset(NEW, "pid"), None);
        assert_eq!(field_offset(NEW, "filename"), None);
        assert_eq!(field_offset("", "child_pid"), None);
        assert_eq!(
            field_offset("\tfield:pid_t child_pid;\toffset:x;\n", "child_pid"),
            None
        );
    }
}
