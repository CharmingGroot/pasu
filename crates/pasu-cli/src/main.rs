//! pasu — wrap any agent in the kernel egress guard, one command, no code
//! changes:
//!
//! ```text
//! sudo pasu run --policy rules.yaml -- python crew.py
//! sudo pasu run --policy rules.yaml -- claude -p "fix the tests"
//! ```
//!
//! `run` creates a dedicated cgroup, attaches the eBPF guard to it (lowered
//! from the same policy YAML the in-process hooks read), starts the command
//! INSIDE that cgroup, and enforces until it exits. Fail-closed: if the guard
//! cannot attach, the command never starts.

// 기본은 unsafe 금지. 다만 자식을 전용 cgroup 에 넣으려면 pre_exec 가 필요하고
// 그것은 본질적으로 unsafe 다(fork 와 exec 사이에서 돌기 때문). forbid 는 국소
// 예외를 허용하지 않으므로 deny 를 쓰고, 그 한 곳만 명시적으로 열어 둔다.
#![deny(unsafe_code)]

mod chain;
mod records;

use pasu_audit::JsonlSink;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::PathBuf;

use anyhow::Context as _;
use clap::Parser;
use pasu_egress::guard::{Guard, GuardConfig, Observations};
use pasu_rules::Ruleset;

#[derive(Debug, Parser)]
#[clap(name = "pasu", about = "a security guard for AI agents")]
enum Cmd {
    /// Run a command inside a dedicated, kernel-guarded cgroup.
    Run(RunArgs),
}

#[derive(Debug, Parser)]
struct RunArgs {
    /// The pasu policy YAML — the same file your agent's hooks can load.
    #[clap(short, long)]
    policy: PathBuf,
    /// Where to create the dedicated cgroup (cgroup v2 hierarchy).
    #[clap(long, default_value = "/sys/fs/cgroup")]
    cgroup_root: PathBuf,
    /// Domain re-resolution interval, seconds.
    #[clap(long, default_value_t = 30)]
    refresh_secs: u64,
    /// Serve the control-plane admin API on this unix socket while running.
    #[clap(long)]
    admin_socket: Option<PathBuf>,
    /// Append this run's start and end records to this file, as pasu-events
    /// JSON lines. Keep it where the guarded command cannot write.
    #[clap(long, value_name = "PATH")]
    events: Option<PathBuf>,
    /// Report opens of paths that begin with this absolute prefix to --events.
    /// Repeatable, up to 8 prefixes of at most 60 bytes. The path is compared
    /// as the command wrote it: relative paths and links are not resolved.
    #[clap(long, value_name = "PREFIX", requires = "events")]
    watch_path: Vec<String>,
    /// The run identifier for --events. A random one is generated if omitted.
    #[clap(long, requires = "events")]
    run_id: Option<String>,
    /// Store the kernel drops pasu reports in this journal database. Repeats
    /// to one destination inside the suppression window are reported once,
    /// and the stored time is when pasu read the drop, not when the kernel
    /// refused it. The file is created if missing. One guard per file.
    #[clap(long, value_name = "PATH")]
    #[cfg(feature = "journal")]
    journal: Option<PathBuf>,
    /// The most records the journal keeps. Older ones are removed first.
    #[clap(long, default_value_t = 100_000)]
    #[cfg(feature = "journal")]
    journal_limit: u32,
    /// Send every kernel drop pasu reports to this OTLP receiver as an OpenTelemetry
    /// span, over HTTP with protobuf bodies. The base URL, for example
    /// `http://localhost:4318`. A receiver that does not answer never changes
    /// a verdict; what it did not take is counted and reported at shutdown.
    #[clap(long, value_name = "URL")]
    #[cfg(feature = "otel")]
    otlp_endpoint: Option<String>,
    /// A file with the bearer token for the OTLP receiver.
    #[clap(long, value_name = "PATH", requires = "otlp_endpoint")]
    #[cfg(feature = "otel")]
    otlp_token_file: Option<PathBuf>,
    /// The agent command to guard (everything after `--`).
    #[clap(last = true, required = true)]
    command: Vec<String>,
}

/// Lower the policy to a guard config for `cgroup_path` (fail-closed on
/// default-allow), printing the lowering report.
fn lower(args: &RunArgs, cgroup_path: PathBuf) -> anyhow::Result<GuardConfig> {
    let yaml = std::fs::read_to_string(&args.policy)
        .with_context(|| format!("read policy {}", args.policy.display()))?;
    let ruleset = Ruleset::from_yaml(&yaml)
        .with_context(|| format!("parse policy {}", args.policy.display()))?;
    let allowlist = ruleset.egress_allowlist()?;

    println!("policy: {}", args.policy.display());
    for ip in &allowlist.ips {
        println!("  kernel allow ip     {ip}");
    }
    for ip6 in &allowlist.ips6 {
        println!("  kernel allow ip     {ip6}");
    }
    for d in &allowlist.domains {
        println!("  kernel allow domain {d}");
    }
    for s in &allowlist.skipped {
        println!("  hook-layer only     {} ({})", s.rule, s.reason);
    }
    if allowlist.ips.is_empty() && allowlist.ips6.is_empty() && allowlist.domains.is_empty() {
        println!("  (no kernel-expressible allow rules: everything is dropped)");
    }

    Ok(GuardConfig {
        cgroup_path,
        allow: allowlist.ips,
        allow6: allowlist.ips6,
        allow_domain: allowlist.domains,
        refresh_secs: args.refresh_secs,
        admin_socket: args.admin_socket.clone(),
        // 커널이 막은 것을 stderr JSONL 로 남긴다(프록시와 같은 형식).
        audit: Some(std::sync::Arc::new(JsonlSink::new(std::io::stderr()))),
        observe: None,
        watch_paths: Vec::new(),
    })
}

/// Add the journal the operator asked for to the guard's sinks. Opened before
/// the guard attaches: a guard told to keep a journal that silently keeps
/// none would mislead its operator.
#[cfg(feature = "journal")]
fn open_journal(
    path: Option<&std::path::Path>,
    limit: u32,
    source: &str,
    cfg: &mut GuardConfig,
) -> anyhow::Result<Option<std::sync::Arc<pasu_audit::JournalSink>>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let (sink, journal) = pasu_audit::add_journal(cfg.audit.take(), path, limit, source)
        .with_context(|| format!("open journal {}", path.display()))?;
    cfg.audit = Some(sink);
    println!("journal: {} (at most {limit} records)", path.display());
    Ok(Some(journal))
}

/// Write what is still queued and report the totals.
#[cfg(feature = "journal")]
fn close_journal(journal: Option<std::sync::Arc<pasu_audit::JournalSink>>) {
    if let Some(stats) = journal.and_then(|sink| sink.finish()) {
        println!(
            "journal stored {} decision(s) and {} gap mark(s), lost {}",
            stats.stored - stats.gaps,
            stats.gaps,
            stats.failed + stats.dropped
        );
    }
}

/// Add the OTLP receiver the operator asked for to the guard's sinks.
#[cfg(feature = "otel")]
fn open_otel(
    endpoint: Option<&str>,
    token_file: Option<&std::path::Path>,
    cfg: &mut GuardConfig,
) -> anyhow::Result<Option<std::sync::Arc<pasu_audit::OtelSink>>> {
    let Some(endpoint) = endpoint else {
        return Ok(None);
    };
    let (sink, otel) = pasu_audit::add_otel(cfg.audit.clone(), endpoint, token_file)
        .map_err(|error| anyhow::anyhow!("--otlp-endpoint: {error}"))?;
    cfg.audit = Some(sink);
    println!("otlp: {endpoint}");
    Ok(Some(otel))
}

/// Send what is still queued and report the totals.
#[cfg(feature = "otel")]
fn close_otel(otel: Option<std::sync::Arc<pasu_audit::OtelSink>>) {
    if let Some(stats) = otel.map(|sink| sink.finish()) {
        println!("otlp sent {} decision(s), lost {}", stats.sent, stats.lost);
    }
}

/// The dedicated cgroup for this run (unique per pasu pid).
fn run_cgroup(root: &std::path::Path) -> PathBuf {
    root.join(format!("pasu-run-{}", std::process::id()))
}

const OTEL_RESOURCE_ATTRIBUTES: &str = "OTEL_RESOURCE_ATTRIBUTES";

/// `OTEL_RESOURCE_ATTRIBUTES` for the command of this run, keeping what was
/// set. Empty when nothing is left to set.
///
/// A claim inherited from an outer run is always removed: the command is in
/// this run, and a stale claim would name another. This run is added unless
/// its identifier would need escaping in the `key=value,…` format, because a
/// mangled claim is worse than no claim.
fn resource_attributes(existing: Option<&str>, run: &str) -> String {
    let plain = !run.is_empty()
        && run
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    let claim = plain.then(|| format!("{}={run}", pasu_observe::genai::RUN_ATTRIBUTE));
    let kept: Vec<&str> = existing
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|pair| !pair.is_empty())
        .filter(|pair| {
            pair.split('=').next().map(str::trim) != Some(pasu_observe::genai::RUN_ATTRIBUTE)
        })
        .collect();
    kept.into_iter()
        .chain(claim.as_deref())
        .collect::<Vec<_>>()
        .join(",")
}

/// Spawn `command` with the child placed into `cgroup` before exec, so its
/// very first syscall is already guarded.
fn spawn_in_cgroup(
    command: &[String],
    cgroup: &std::path::Path,
    run: Option<&str>,
) -> anyhow::Result<std::process::Child> {
    let procs = cgroup.join("cgroup.procs");
    let mut cmd = std::process::Command::new(&command[0]);
    cmd.args(&command[1..]);
    // An agent that exports OpenTelemetry spans then labels them with this run.
    let existing = std::env::var(OTEL_RESOURCE_ATTRIBUTES).ok();
    if let Some(run) = run {
        let value = resource_attributes(existing.as_deref(), run);
        if value.is_empty() {
            cmd.env_remove(OTEL_RESOURCE_ATTRIBUTES);
        } else {
            cmd.env(OTEL_RESOURCE_ATTRIBUTES, value);
        }
    }
    // SAFETY: pre_exec 의 클로저는 fork 와 exec 사이에서 돌므로 async-signal-safe
    // 해야 한다. 여기서 하는 일은 getpid 와 이미 열려 있는 경로에 대한 write 뿐이고,
    // 힙 할당이나 락을 잡지 않는다. 자식이 스스로 cgroup 에 들어가야 하는 이유는
    // 부모가 넣으면 그 사이에 자식이 egress 를 낼 수 있기 때문이다(경합).
    #[allow(unsafe_code)]
    unsafe {
        cmd.pre_exec(move || {
            let pid = libc::getpid().to_string();
            std::fs::write(&procs, pid)?;
            Ok(())
        });
    }
    cmd.spawn()
        .with_context(|| format!("spawn `{}`", command.join(" ")))
}

async fn run(args: RunArgs) -> anyhow::Result<i32> {
    let cgroup = run_cgroup(&args.cgroup_root);
    std::fs::create_dir(&cgroup)
        .with_context(|| format!("create cgroup {} (root? cgroup v2?)", cgroup.display()))?;
    println!("cgroup: {}", cgroup.display());

    // The start record is on disk before the guard attaches and before the
    // command exists, so nothing observed can precede its own run.
    let log = match &args.events {
        Some(path) => match records::RunLog::start(path, args.run_id.clone(), &cgroup) {
            Ok(log) => {
                println!("run: {}", log.run());
                Some(records::SharedLog::new(log))
            }
            Err(e) => {
                let _ = std::fs::remove_dir(&cgroup);
                return Err(e);
            }
        },
        None => None,
    };

    #[cfg(feature = "journal")]
    let mut journal = None;
    #[cfg(feature = "otel")]
    let mut otel = None;
    // Attach BEFORE the agent starts — from its first instruction it is guarded.
    let attached = async {
        let mut cfg = lower(&args, cgroup.clone())?;
        #[cfg(feature = "journal")]
        {
            journal = open_journal(
                args.journal.as_deref(),
                args.journal_limit,
                "pasu-run",
                &mut cfg,
            )?;
        }
        #[cfg(feature = "otel")]
        {
            otel = open_otel(
                args.otlp_endpoint.as_deref(),
                args.otlp_token_file.as_deref(),
                &mut cfg,
            )?;
        }
        cfg.watch_paths = args.watch_path.clone();
        cfg.observe = log
            .clone()
            .map(|log| std::sync::Arc::new(log) as std::sync::Arc<dyn Observations>);
        Guard::attach(cfg).await
    }
    .await;
    let guard = match attached {
        Ok(guard) => guard,
        Err(e) => {
            // Nothing ran: close the run that was announced.
            if let Some(log) = &log {
                let _ = log.end(&cgroup);
            }
            let _ = std::fs::remove_dir(&cgroup);
            return Err(e);
        }
    };

    // Spawn the agent into the guarded cgroup, then run the guard (DNS refresh +
    // admin) concurrently until the agent exits. Keeping the guard in this task
    // (not tokio::spawn) avoids requiring the eBPF handle to be `Send`; when the
    // agent finishes, the `hold` future is dropped, detaching the program.
    let run_id = log.as_ref().and_then(records::SharedLog::run);
    let child = match spawn_in_cgroup(&args.command, &cgroup, run_id.as_deref()) {
        Ok(child) => child,
        Err(e) => {
            drop(guard);
            if let Some(log) = &log {
                let _ = log.end(&cgroup);
            }
            let _ = std::fs::remove_dir(&cgroup);
            return Err(e);
        }
    };
    let wait = tokio::task::spawn_blocking(move || {
        let mut child = child;
        child.wait()
    });

    // The guard holds until the agent exits, then reads what the kernel
    // recorded last before it detaches.
    let mut exited = None;
    guard
        .hold(async {
            exited = Some(wait.await);
        })
        .await?;
    let status = exited.context("the guard stopped before the command exited")???;
    // guard dropped here (hold returned) -> eBPF detaches.
    #[cfg(feature = "journal")]
    close_journal(journal);
    #[cfg(feature = "otel")]
    close_otel(otel);
    if let Some(log) = log {
        // A record file that stopped during the run was reported then. Its
        // run has no end record, and that is not reported a second time.
        let reported = log.stopped();
        match log.end(&cgroup) {
            Ok(true) => {}
            Err(_) if reported => {}
            Ok(false) => eprintln!(
                "pasu: processes remain in {}, so the run has no end record",
                cgroup.display()
            ),
            Err(e) => eprintln!("pasu: the end record was not written: {e:#}"),
        }
    }
    let _ = std::fs::remove_dir(&cgroup);

    let code = status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
    println!("guarded command exited: {status}");
    Ok(code)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();
    let Cmd::Run(args) = Cmd::parse();
    let code = run(args).await?;
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The same guard as `pasu-proxy`: clap's `help` is a default feature and
    /// the workspace turns defaults off, so this fails with a plain
    /// `UnknownArgument` the moment someone trims that feature list again.
    #[test]
    fn help_is_actually_available() {
        let error =
            Cmd::try_parse_from(["pasu", "--help"]).expect_err("--help exits rather than parsing");

        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::DisplayHelp,
            "--help must print help, not fail as an unknown argument"
        );
    }

    fn args(policy: &std::path::Path) -> RunArgs {
        RunArgs {
            policy: policy.to_path_buf(),
            cgroup_root: "/sys/fs/cgroup".into(),
            refresh_secs: 30,
            admin_socket: None,
            events: None,
            watch_path: Vec::new(),
            run_id: None,
            #[cfg(feature = "journal")]
            journal: None,
            #[cfg(feature = "journal")]
            journal_limit: 1,
            #[cfg(feature = "otel")]
            otlp_endpoint: None,
            #[cfg(feature = "otel")]
            otlp_token_file: None,
            command: vec!["true".into()],
        }
    }

    #[test]
    fn the_run_is_added_to_the_resource_attributes_the_command_inherits() {
        let key = pasu_observe::genai::RUN_ATTRIBUTE;
        assert_eq!(resource_attributes(None, "run-a"), format!("{key}=run-a"));
        assert_eq!(
            resource_attributes(Some("service.name=agent, team=x"), "run-a"),
            format!("service.name=agent,team=x,{key}=run-a")
        );
        // A claim inherited from an outer run is replaced, not duplicated,
        // however many times it was set.
        assert_eq!(
            resource_attributes(
                Some(&format!("{key}=outer,service.name=agent, {key} = older")),
                "inner"
            ),
            format!("service.name=agent,{key}=inner")
        );
    }

    /// An identifier the format cannot carry is not claimed, and neither is
    /// the run the command was started from: no claim, never a wrong one.
    #[test]
    fn an_unrepresentable_run_leaves_no_claim_behind() {
        let key = pasu_observe::genai::RUN_ATTRIBUTE;
        for unsafe_id in ["", "a,b", "a=b", "a b", "a%2Cb"] {
            assert_eq!(resource_attributes(None, unsafe_id), "", "{unsafe_id:?}");
            assert_eq!(
                resource_attributes(Some(&format!("service.name=agent,{key}=old")), unsafe_id),
                "service.name=agent",
                "{unsafe_id:?}"
            );
            assert_eq!(
                resource_attributes(Some(&format!("{key}=old")), unsafe_id),
                "",
                "{unsafe_id:?}"
            );
        }
    }

    #[test]
    fn run_cgroup_is_dedicated_and_unique_per_pid() {
        let p = run_cgroup(std::path::Path::new("/sys/fs/cgroup"));
        assert!(p.starts_with("/sys/fs/cgroup"));
        assert_ne!(p, std::path::Path::new("/sys/fs/cgroup")); // never the root
        assert!(
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("pasu-run-")
        );
    }

    #[test]
    fn lowers_policy_like_the_daemon() {
        let dir = std::env::temp_dir().join("pasu-cli-test-lower");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rules.yaml");
        std::fs::write(
            &path,
            "rules:\n  - name: allow-dns\n    match: { host: \"1.1.1.1\" }\n    action: allow\ndefault: deny\n",
        )
        .unwrap();
        let cfg = lower(&args(&path), "/sys/fs/cgroup/x".into()).unwrap();
        assert_eq!(cfg.allow, vec![std::net::Ipv4Addr::new(1, 1, 1, 1)]);
        assert!(cfg.allow_domain.is_empty());
    }

    #[test]
    fn default_allow_policy_is_rejected() {
        let dir = std::env::temp_dir().join("pasu-cli-test-default");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rules.yaml");
        std::fs::write(&path, "rules: []\ndefault: allow\n").unwrap();
        assert!(lower(&args(&path), "/sys/fs/cgroup/x".into()).is_err());
    }
}
