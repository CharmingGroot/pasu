//! The kernel guard itself: load the eBPF program, populate the ALLOW map,
//! attach to a cgroup, optionally serve the control-plane admin socket, and
//! hold until shutdown.
//!
//! Extracted from the `pasu-egress` binary so composition roots (the binary,
//! `pasu-daemon`) can run the same guard from different policy sources.
//!
//! This module owns the order of things: what is loaded, attached and
//! released, and when. The parts live in private modules. [`filter`] keeps
//! the allowlist and records refusals, [`observation`] attaches and reads the
//! observation programs, and [`control`] serves the admin socket.

mod control;
mod filter;
mod observation;

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use aya::maps::{PerCpuArray, RingBuf};
use aya::programs::{CgroupSkb, CgroupSkbAttachType, links::CgroupAttachMode};
use log::{debug, warn};
use tokio::net::UnixListener;
use tokio::signal;
use tokio::sync::mpsc;

use pasu_core::AuditSink;
pub use pasu_ebpf_common::{
    OBS_CONNECT, OBS_EXEC, OBS_OPEN, ObsEvent, WATCH_PATHS_MAX, WATCH_PREFIX_MAX,
};

use crate::admin::{Command, Status};
use control::serve_admin;
use filter::{allow_insert, allow_list, allow_remove, drain_drops, refresh_domains};
pub use observation::Observations;
use observation::{Losses, attach_observation, drain_observed};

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
