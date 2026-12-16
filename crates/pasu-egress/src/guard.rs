//! The kernel guard itself: load the eBPF program, populate the ALLOW map,
//! attach to a cgroup, optionally serve the control-plane admin socket, and
//! hold until shutdown.
//!
//! Extracted from the `pasu-egress` binary so composition roots (the binary,
//! `pasu-daemon`) can run the same guard from different policy sources.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use aya::maps::{Array, HashMap as AyaHashMap, MapData, PerCpuArray, RingBuf};
use aya::programs::{
    CgroupSkb, CgroupSkbAttachType, CgroupSockAddr, RawTracePoint, TracePoint,
    links::CgroupAttachMode,
};
#[rustfmt::skip]
use log::{debug, warn};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::signal;
use tokio::sync::{mpsc, oneshot};

use pasu_core::{AuditRecord, AuditSink, Event, EventKind, Verdict};
use pasu_ebpf_common::{
    CFG_CGROUP, CFG_EXEC_FILENAME, CFG_FORK_CHILD_PID, CFG_NR_OPENAT, CFG_NR_OPENAT2,
    CFG_REGS_ARG1, CFG_REGS_NR, DropEvent, WatchPath,
};
pub use pasu_ebpf_common::{
    OBS_CONNECT, OBS_EXEC, OBS_OPEN, ObsEvent, WATCH_PATHS_MAX, WATCH_PREFIX_MAX,
};

use crate::admin::{self, Command, Status};

/// Everything the guard needs to run: where to attach and what to allow.
pub struct GuardConfig {
    /// Dedicated cgroup v2 path (never the root cgroup).
    pub cgroup_path: PathBuf,
    /// Static IPv4 allow entries.
    pub allow: Vec<Ipv4Addr>,
    /// Destination IPv6 addresses allowed to egress (static allow entries).
    pub allow6: Vec<Ipv6Addr>,
    /// Domains whose resolved IPv4s are allowed (re-resolved periodically).
    pub allow_domain: Vec<String>,
    /// Domain re-resolution interval, seconds.
    pub refresh_secs: u64,
    /// Optional control-plane admin socket (unix). None disables it.
    pub admin_socket: Option<PathBuf>,
    /// Where kernel drops are recorded. None keeps the previous behaviour
    /// (the kernel blocks silently).
    ///
    /// 강제 계층이 아무 기록을 남기지 않으면 운영자는 "왜 못 나갔는지"를
    /// 감사 로그로 답할 수 없다. 협조 계층(proxy)은 이미 기록하고 있었다.
    pub audit: Option<Arc<dyn AuditSink>>,
    /// Where process starts and connection attempts in the cgroup are
    /// reported. None attaches no observation program.
    pub observe: Option<Arc<dyn Observations>>,
    /// Absolute path prefixes whose opens are reported to `observe`. At most
    /// [`WATCH_PATHS_MAX`] prefixes of at most [`WATCH_PREFIX_MAX`] bytes.
    /// Empty attaches no file program.
    pub watch_paths: Vec<String>,
}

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
fn attach_observation(ebpf: &mut aya::Ebpf, cfg: &GuardConfig) -> anyhow::Result<()> {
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
struct Losses {
    counter: Option<PerCpuArray<MapData, u64>>,
    reported: u64,
    sink: Arc<dyn Observations>,
}

impl Losses {
    fn report(&mut self) {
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

/// Record every waiting kernel drop.
fn drain_drops(ring: &mut RingBuf<MapData>, sink: &dyn AuditSink) {
    while let Some(item) = ring.next() {
        if item.len() >= core::mem::size_of::<DropEvent>() {
            // SAFETY: 길이를 확인했고 DropEvent 는 repr(C) Pod 이라 커널이 쓴
            // 바이트를 그대로 읽어도 된다. 정렬은 read_unaligned 가 처리한다.
            let event: DropEvent = unsafe { core::ptr::read_unaligned(item.as_ptr().cast()) };
            record_drop(sink, &event);
        }
    }
}

/// Hand every waiting record to the sink.
fn drain_observed(ring: &mut RingBuf<MapData>, sink: &dyn Observations) {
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

/// Register a map's file descriptor with the runtime for read readiness.
fn async_fd<T: std::os::fd::AsRawFd>(inner: T) -> std::io::Result<tokio::io::unix::AsyncFd<T>> {
    // SAFETY: the descriptor belongs to `inner`, which the AsyncFd owns for as
    // long as the registration lives.
    unsafe {
        tokio::io::unix::AsyncFd::register_with_interest(inner, tokio::io::Interest::READABLE)
    }
    .map_err(std::io::Error::from)
}

impl std::fmt::Debug for GuardConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardConfig")
            .field("cgroup_path", &self.cgroup_path)
            .field("allow", &self.allow)
            .field("allow6", &self.allow6)
            .field("allow_domain", &self.allow_domain)
            .field("refresh_secs", &self.refresh_secs)
            .field("admin_socket", &self.admin_socket)
            .field("audit", &self.audit.is_some())
            .field("observe", &self.observe.is_some())
            .finish()
    }
}

/// Resolve a domain to its IP addresses (best-effort; empty on failure). Both
/// families — v4 goes to the ALLOW map, v6 to ALLOW6.
async fn resolve(domain: &str) -> Vec<IpAddr> {
    match tokio::net::lookup_host(format!("{domain}:443")).await {
        Ok(addrs) => addrs.map(|sa| sa.ip()).collect(),
        Err(e) => {
            warn!("resolve {domain} failed: {e}");
            Vec::new()
        }
    }
}

/// Resolve every domain and inject the resulting IPs into the ALLOW/ALLOW6 maps.
async fn refresh_domains(ebpf: &mut aya::Ebpf, domains: &[String]) -> anyhow::Result<()> {
    let mut ips = Vec::new();
    for d in domains {
        ips.extend(resolve(d).await);
    }
    for ip in ips {
        allow_insert(ebpf, ip)?;
    }
    Ok(())
}

fn allow_insert(ebpf: &mut aya::Ebpf, ip: IpAddr) -> anyhow::Result<()> {
    match ip {
        IpAddr::V4(v4) => {
            let mut allow: AyaHashMap<_, u32, u8> =
                AyaHashMap::try_from(ebpf.map_mut("ALLOW").context("ALLOW map not found")?)?;
            allow.insert(u32::from(v4), 1u8, 0)?;
        }
        IpAddr::V6(v6) => {
            let mut allow: AyaHashMap<_, u128, u8> =
                AyaHashMap::try_from(ebpf.map_mut("ALLOW6").context("ALLOW6 map not found")?)?;
            allow.insert(u128::from(v6), 1u8, 0)?;
        }
    }
    Ok(())
}

fn allow_remove(ebpf: &mut aya::Ebpf, ip: IpAddr) -> anyhow::Result<()> {
    match ip {
        IpAddr::V4(v4) => {
            let mut allow: AyaHashMap<_, u32, u8> =
                AyaHashMap::try_from(ebpf.map_mut("ALLOW").context("ALLOW map not found")?)?;
            allow.remove(&u32::from(v4))?;
        }
        IpAddr::V6(v6) => {
            let mut allow: AyaHashMap<_, u128, u8> =
                AyaHashMap::try_from(ebpf.map_mut("ALLOW6").context("ALLOW6 map not found")?)?;
            allow.remove(&u128::from(v6))?;
        }
    }
    Ok(())
}

/// Read the current ALLOW + ALLOW6 map keys as sorted IP strings.
fn allow_list(ebpf: &aya::Ebpf) -> Vec<String> {
    let mut out: Vec<IpAddr> = Vec::new();
    if let Some(map) = ebpf.map("ALLOW") {
        if let Ok(allow) = <AyaHashMap<_, u32, u8>>::try_from(map) {
            out.extend(
                allow
                    .keys()
                    .filter_map(Result::ok)
                    .map(|k| IpAddr::from(Ipv4Addr::from(k))),
            );
        }
    }
    if let Some(map) = ebpf.map("ALLOW6") {
        if let Ok(allow) = <AyaHashMap<_, u128, u8>>::try_from(map) {
            out.extend(
                allow
                    .keys()
                    .filter_map(Result::ok)
                    .map(|k| IpAddr::from(Ipv6Addr::from(k))),
            );
        }
    }
    out.sort();
    out.into_iter().map(|ip| ip.to_string()).collect()
}

/// Accept connections on the admin socket and forward parsed requests to the
/// guard loop over `tx`. One request/response per line.
async fn serve_admin(listener: UnixListener, tx: mpsc::Sender<Command>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let tx = tx.clone();
        tokio::spawn(async move {
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let reply = handle_line(&line, &tx).await;
                if write
                    .write_all(format!("{reply}\n").as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
    }
}

/// Turn one request line into a JSON reply (sending it through the guard loop).
async fn handle_line(line: &str, tx: &mpsc::Sender<Command>) -> String {
    let req = match admin::parse_request(line) {
        Ok(r) => r,
        Err(e) => return err_json(&e),
    };
    match req {
        admin::Request::Status => {
            let (rtx, rrx) = oneshot::channel();
            if tx.send(Command::Status(rtx)).await.is_err() {
                return err_json("guard is shutting down");
            }
            match rrx.await {
                Ok(status) => {
                    serde_json::to_string(&status).unwrap_or_else(|e| err_json(&e.to_string()))
                }
                Err(_) => err_json("no reply from guard"),
            }
        }
        admin::Request::Allow(ip) | admin::Request::Deny(ip) => {
            let (rtx, rrx) = oneshot::channel();
            let cmd = if matches!(req, admin::Request::Allow(_)) {
                Command::Allow(ip, rtx)
            } else {
                Command::Deny(ip, rtx)
            };
            if tx.send(cmd).await.is_err() {
                return err_json("guard is shutting down");
            }
            match rrx.await {
                Ok(Ok(())) => "{\"ok\":true}".to_string(),
                Ok(Err(e)) => err_json(&e),
                Err(_) => err_json("no reply from guard"),
            }
        }
    }
}

fn err_json(msg: &str) -> String {
    serde_json::json!({ "ok": false, "error": msg }).to_string()
}

/// An attached guard: the eBPF program is loaded, populated, and attached to
/// the cgroup. Egress is enforced from the moment `attach` returns — callers
/// (`pasu-egress`, `pasu-daemon`, `pasu run`) then [`Guard::hold`] it for as
/// long as protection should last.
/// ring buffer 에서 읽은 바이트를 감사 레코드로 옮긴다.
///
/// 억제된 건수가 있으면 사유에 함께 적는다 — 커널이 창 안의 반복을 눌렀다는
/// 사실 자체가 운영 정보다.
fn record_drop(sink: &dyn AuditSink, ev: &DropEvent) {
    let host = match ev.family {
        4 => Ipv4Addr::new(ev.addr[0], ev.addr[1], ev.addr[2], ev.addr[3]).to_string(),
        6 => Ipv6Addr::from(ev.addr).to_string(),
        other => format!("unknown-family-{other}"),
    };
    let reason = if ev.suppressed > 0 {
        format!(
            "kernel egress drop (not in allowlist); {} more suppressed in the last window",
            ev.suppressed
        )
    } else {
        "kernel egress drop (not in allowlist)".to_string()
    };
    let event = Event {
        kind: EventKind::Egress {
            host,
            port: ev.port,
        },
    };
    sink.record(&AuditRecord::new(
        "ebpf-egress",
        &event,
        &Verdict::Deny(reason),
    ));
}

pub struct Guard {
    ebpf: aya::Ebpf,
    cfg: GuardConfig,
    admin_rx: mpsc::Receiver<Command>,
    admin_enabled: bool,
}

impl Guard {
    /// Load the eBPF program, fill the ALLOW map, attach to the cgroup, and
    /// start the admin socket (when configured). Fail-closed: any error means
    /// nothing runs guarded.
    pub async fn attach(cfg: GuardConfig) -> anyhow::Result<Self> {
        // Bump the memlock rlimit for older kernels (https://lwn.net/Articles/837122/).
        let rlim = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
        if ret != 0 {
            debug!("remove limit on locked memory failed, ret is: {ret}");
        }

        let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/pasu-egress"
        )))?;
        match aya_log::EbpfLogger::init(&mut ebpf) {
            Err(e) => warn!("failed to initialize eBPF logger: {e}"),
            Ok(logger) => {
                let mut logger = async_fd(logger)?;
                tokio::task::spawn(async move {
                    loop {
                        let mut guard = logger.readable_mut().await.unwrap();
                        guard.get_inner_mut().flush();
                        guard.clear_ready();
                    }
                });
            }
        }

        // Control plane → eBPF: inject static IPs into the ALLOW / ALLOW6 maps.
        for ip in &cfg.allow {
            allow_insert(&mut ebpf, IpAddr::V4(*ip))?;
            println!("allowlist += {ip}");
        }
        for ip6 in &cfg.allow6 {
            allow_insert(&mut ebpf, IpAddr::V6(*ip6))?;
            println!("allowlist += {ip6}");
        }
        if !cfg.allow_domain.is_empty() {
            refresh_domains(&mut ebpf, &cfg.allow_domain).await?;
            for d in &cfg.allow_domain {
                println!("allowlist += {d} (resolved, refresh {}s)", cfg.refresh_secs);
            }
        }

        let cgroup = std::fs::File::open(&cfg.cgroup_path)
            .with_context(|| format!("{}", cfg.cgroup_path.display()))?;
        let program: &mut CgroupSkb = ebpf.program_mut("pasu_egress").unwrap().try_into()?;
        program.load()?;
        program.attach(
            cgroup,
            CgroupSkbAttachType::Egress,
            CgroupAttachMode::default(),
        )?;

        // Attached after the filter: observing a cgroup nothing guards would
        // suggest protection that is not there.
        if cfg.observe.is_some() {
            attach_observation(&mut ebpf, &cfg).context("attach observation")?;
        }

        // Optional admin socket. Keep a receiver even when disabled so the
        // select arm compiles; it just never fires.
        let (admin_tx, admin_rx) = mpsc::channel::<Command>(16);
        let admin_enabled = cfg.admin_socket.is_some();
        if let Some(path) = &cfg.admin_socket {
            let _ = std::fs::remove_file(path); // clear a stale socket
            let listener = UnixListener::bind(path)
                .with_context(|| format!("bind admin socket {}", path.display()))?;
            println!("admin socket: {}", path.display());
            tokio::spawn(serve_admin(listener, admin_tx));
        } else {
            drop(admin_tx);
        }

        Ok(Self {
            ebpf,
            cfg,
            admin_rx,
            admin_enabled,
        })
    }

    /// Keep enforcing (DNS refresh + admin commands) until `shutdown` resolves.
    /// Dropping the guard afterwards detaches the eBPF program.
    pub async fn hold<F: Future<Output = ()>>(mut self, shutdown: F) -> anyhow::Result<()> {
        let mut interval = tokio::time::interval(Duration::from_secs(self.cfg.refresh_secs));
        interval.tick().await; // consume the immediate first tick
        let refreshing = !self.cfg.allow_domain.is_empty();

        // 커널이 올리는 드롭 이벤트를 감사로 흘린다. sink 가 없으면 맵을
        // 열지 않는다 — 기존 동작(조용한 차단) 그대로다.
        //
        // ring buffer 는 읽을 것이 있을 때만 readable 이 되므로 AsyncFd 로 감싸
        // select 안에 둔다. 여기서 실패해도 차단에는 영향이 없다 — 기록을
        // 잃을지언정 통과시키지 않는다.
        //
        // sink 와 fd 를 따로 두는 이유: select 안에서 fd 를 가변 대여하는 동안
        // 같은 변수를 다시 대여할 수 없다.
        let audit = self.cfg.audit.clone();
        let mut drops = match &audit {
            Some(_) => match self.ebpf.take_map("DROPS") {
                Some(map) => match RingBuf::try_from(map) {
                    Ok(rb) => match async_fd(rb) {
                        Ok(fd) => Some(fd),
                        Err(e) => {
                            warn!("kernel drop audit disabled (async fd): {e}");
                            None
                        }
                    },
                    Err(e) => {
                        warn!("kernel drop audit disabled (ring buffer): {e}");
                        None
                    }
                },
                None => {
                    warn!("kernel drop audit disabled: DROPS map not found");
                    None
                }
            },
            None => None,
        };

        // The ring and the loss counter are separate so that the select arm
        // can borrow the ring while the handler uses the counter.
        let (mut observed, mut losses) = match self.cfg.observe.clone() {
            Some(sink) => {
                let ring = RingBuf::try_from(
                    self.ebpf
                        .take_map("OBSERVED")
                        .context("OBSERVED map not found")?,
                )?;
                let counter = self
                    .ebpf
                    .take_map("OBS_LOST")
                    .and_then(|map| PerCpuArray::try_from(map).ok());
                let losses = Losses {
                    counter,
                    reported: 0,
                    sink,
                };
                (Some(async_fd(ring)?), Some(losses))
            }
            None => (None, None),
        };

        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                ready = async {
                    match observed.as_mut() {
                        Some(fd) => fd.readable_mut().await.ok(),
                        None => std::future::pending().await,
                    }
                }, if observed.is_some() => {
                    if let (Some(mut guard), Some(losses)) = (ready, losses.as_mut()) {
                        drain_observed(guard.get_inner_mut(), losses.sink.as_ref());
                        guard.clear_ready();
                        losses.report();
                    }
                }
                // 드롭 이벤트 배치를 읽어 감사로 남긴다.
                ready = async {
                    match drops.as_mut() {
                        Some(fd) => fd.readable_mut().await.ok(),
                        // sink 가 없으면 이 갈래는 영원히 대기한다.
                        None => std::future::pending().await,
                    }
                }, if drops.is_some() => {
                    if let (Some(mut guard), Some(sink)) = (ready, audit.as_ref()) {
                        drain_drops(guard.get_inner_mut(), sink.as_ref());
                        guard.clear_ready();
                    }
                }
                _ = interval.tick(), if refreshing => {
                    if let Err(e) = refresh_domains(&mut self.ebpf, &self.cfg.allow_domain).await {
                        warn!("domain refresh failed: {e}");
                    }
                }
                cmd = self.admin_rx.recv(), if self.admin_enabled => {
                    match cmd {
                        Some(Command::Status(reply)) => {
                            let _ = reply.send(Status {
                                cgroup_path: self.cfg.cgroup_path.display().to_string(),
                                attached: true,
                                refresh_secs: self.cfg.refresh_secs,
                                allow_ips: allow_list(&self.ebpf),
                                allow_domains: self.cfg.allow_domain.clone(),
                            });
                        }
                        Some(Command::Allow(ip, reply)) => {
                            let _ = reply.send(allow_insert(&mut self.ebpf, ip).map_err(|e| e.to_string()));
                        }
                        Some(Command::Deny(ip, reply)) => {
                            let _ = reply.send(allow_remove(&mut self.ebpf, ip).map_err(|e| e.to_string()));
                        }
                        None => {}
                    }
                }
                _ = &mut shutdown => break,
            }
        }
        // A drop reported as the guard was told to stop is still in the buffer.
        if let (Some(fd), Some(sink)) = (drops.as_mut(), audit.as_ref()) {
            drain_drops(fd.get_mut(), sink.as_ref());
        }
        // What the last processes did is still in the buffer.
        if let (Some(fd), Some(losses)) = (observed.as_mut(), losses.as_mut()) {
            drain_observed(fd.get_mut(), losses.sink.as_ref());
            losses.report();
        }
        if let Some(path) = &self.cfg.admin_socket {
            let _ = std::fs::remove_file(path);
        }
        Ok(())
    }
}

/// Load, populate, attach, optionally serve admin, and hold until a shutdown signal.
pub async fn run(cfg: GuardConfig) -> anyhow::Result<()> {
    let guard = Guard::attach(cfg).await?;
    println!("Waiting for SIGINT/SIGTERM...");
    guard.hold(shutdown_signal()).await?;
    println!("Exiting...");
    Ok(())
}

/// Wait for SIGINT (Ctrl-C) or SIGTERM, whichever comes first.
///
/// Containers and systemd send **SIGTERM**, then SIGKILL after a grace period.
/// Waiting only on SIGINT means the eBPF program is never detached through the
/// normal path — the guard is killed with the cgroup program still attached.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match signal::unix::signal(signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

#[cfg(test)]
mod observation_tests {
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
