//! pasu-daemon — one policy file, both layers.
//!
//! Reads the same rules YAML the proxy evaluates, lowers its `allow` rules
//! to the kernel egress allowlist (`Ruleset::egress_allowlist`), and runs the
//! eBPF guard. Rules the kernel cannot express (suffix hosts) are reported and
//! stay enforced at the hook layer — the kernel remains default-deny, so the
//! lowering can only be narrower than the policy, never wider.

// 이 crate 에는 unsafe 가 필요 없다. 선언해 두면 향후 유입을 컴파일 타임에 막는다.
#![forbid(unsafe_code)]
use anyhow::Context as _;
use clap::Parser;
use pasu_audit::JsonlSink;
use pasu_egress::guard::{self, GuardConfig};
use pasu_rules::Ruleset;

#[derive(Debug, Parser)]
struct Opt {
    /// A single pasu policy YAML — the SAME file the proxy loads. Mutually
    /// exclusive with `--policy-dir`.
    #[clap(short, long)]
    policy: Option<std::path::PathBuf>,
    /// A policy directory with `default/` (project-shipped, overwritten on
    /// upgrade) and `user/` (customization, preserved) subdirs of `*.yaml`
    /// rules. The user rules layer on top (take precedence). Mutually exclusive
    /// with `--policy`.
    #[clap(long)]
    policy_dir: Option<std::path::PathBuf>,
    /// cgroup v2 path to attach to. Must be a DEDICATED cgroup: default-deny on
    /// the root cgroup would cut the host's own egress (SSH included).
    #[clap(short, long)]
    cgroup_path: std::path::PathBuf,
    /// Domain re-resolution interval, seconds.
    #[clap(long, default_value_t = 30)]
    refresh_secs: u64,
    /// Serve the control-plane admin API on this unix socket (status + live
    /// allow/deny). Omit to disable.
    #[clap(long)]
    admin_socket: Option<std::path::PathBuf>,
    /// Store the kernel drops pasu reports in this journal database. Repeats
    /// to one destination inside the suppression window are reported once,
    /// and the stored time is when pasu read the drop, not when the kernel
    /// refused it. The file is created if missing. One guard per file.
    #[clap(long, value_name = "PATH")]
    #[cfg(feature = "journal")]
    journal: Option<std::path::PathBuf>,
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
    otlp_token_file: Option<std::path::PathBuf>,
}

/// Load the ruleset from exactly one of `--policy <file>` or `--policy-dir
/// <dir>` (the latter layers `user/` over `default/`).
fn load_ruleset(opt: &Opt) -> anyhow::Result<Ruleset> {
    match (&opt.policy, &opt.policy_dir) {
        (Some(file), None) => {
            let yaml = std::fs::read_to_string(file)
                .with_context(|| format!("read policy {}", file.display()))?;
            Ruleset::from_yaml(&yaml).with_context(|| format!("parse policy {}", file.display()))
        }
        (None, Some(dir)) => {
            let base = Ruleset::from_dir(&dir.join("default"))
                .with_context(|| format!("read {}/default", dir.display()))?;
            let user = Ruleset::from_dir(&dir.join("user"))
                .with_context(|| format!("read {}/user", dir.display()))?;
            Ok(base.layered(user))
        }
        (Some(_), Some(_)) => anyhow::bail!("use only one of --policy or --policy-dir"),
        (None, None) => anyhow::bail!("provide --policy <file> or --policy-dir <dir>"),
    }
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

fn load(opt: Opt) -> anyhow::Result<GuardConfig> {
    let ruleset = load_ruleset(&opt)?;
    let allowlist = ruleset.egress_allowlist()?;

    let source = match (&opt.policy, &opt.policy_dir) {
        (Some(file), _) => file.display().to_string(),
        (_, Some(dir)) => format!("{}/{{default,user}}", dir.display()),
        _ => String::new(),
    };
    println!("policy: {source}");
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
        cgroup_path: opt.cgroup_path,
        allow: allowlist.ips,
        allow6: allowlist.ips6,
        allow_domain: allowlist.domains,
        refresh_secs: opt.refresh_secs,
        admin_socket: opt.admin_socket,
        audit: Some(std::sync::Arc::new(JsonlSink::new(std::io::stderr()))),
        observe: None,
        watch_paths: Vec::new(),
    })
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();
    let opt = Opt::parse();
    #[cfg(feature = "journal")]
    let (journal_path, journal_limit) = (opt.journal.clone(), opt.journal_limit);
    #[cfg(feature = "otel")]
    let (otlp_endpoint, otlp_token_file) = (opt.otlp_endpoint.clone(), opt.otlp_token_file.clone());
    #[allow(unused_mut)]
    let mut cfg = load(opt)?;
    #[cfg(feature = "journal")]
    let journal = open_journal(
        journal_path.as_deref(),
        journal_limit,
        "pasu-daemon",
        &mut cfg,
    )?;
    #[cfg(feature = "otel")]
    let otel = open_otel(
        otlp_endpoint.as_deref(),
        otlp_token_file.as_deref(),
        &mut cfg,
    )?;
    let served = guard::run(cfg).await;
    #[cfg(feature = "journal")]
    close_journal(journal);
    #[cfg(feature = "otel")]
    close_otel(otel);
    served
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The same guard as `pasu-proxy`: clap's `help` is a default feature and
    /// the workspace turns defaults off, so this fails with a plain
    /// `UnknownArgument` the moment someone trims that feature list again.
    #[test]
    fn help_is_actually_available() {
        let error = Opt::try_parse_from(["pasu-daemon", "--help"])
            .expect_err("--help exits rather than parsing");

        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::DisplayHelp,
            "--help must print help, not fail as an unknown argument"
        );
    }

    fn opt(policy: &std::path::Path) -> Opt {
        Opt {
            policy: Some(policy.to_path_buf()),
            policy_dir: None,
            cgroup_path: "/sys/fs/cgroup/pasu-agent".into(),
            refresh_secs: 30,
            admin_socket: None,
            #[cfg(feature = "journal")]
            journal: None,
            #[cfg(feature = "journal")]
            journal_limit: 1,
            #[cfg(feature = "otel")]
            otlp_endpoint: None,
            #[cfg(feature = "otel")]
            otlp_token_file: None,
        }
    }

    #[test]
    fn loads_policy_into_guard_config() {
        let dir = std::env::temp_dir().join("pasu-daemon-test-load");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rules.yaml");
        std::fs::write(
            &path,
            "rules:\n\
             \x20 - name: allow-dns\n\
             \x20   match: { host: \"1.1.1.1\" }\n\
             \x20   action: allow\n\
             \x20 - name: allow-llm\n\
             \x20   match: { host: \"api.openai.com\" }\n\
             \x20   action: allow\n\
             default: deny\n",
        )
        .unwrap();

        let cfg = load(opt(&path)).unwrap();
        assert_eq!(cfg.allow, vec![std::net::Ipv4Addr::new(1, 1, 1, 1)]);
        assert_eq!(cfg.allow_domain, vec!["api.openai.com".to_string()]);
    }

    #[test]
    fn default_allow_policy_is_rejected() {
        // fail-closed: refuse to run rather than silently invert the default.
        let dir = std::env::temp_dir().join("pasu-daemon-test-default");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rules.yaml");
        std::fs::write(&path, "rules: []\ndefault: allow\n").unwrap();
        assert!(load(opt(&path)).is_err());
    }

    #[test]
    fn policy_dir_layers_user_over_default() {
        let root = std::env::temp_dir().join("pasu-daemon-test-policydir");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("default")).unwrap();
        std::fs::create_dir_all(root.join("user")).unwrap();
        // Project baseline allows 1.1.1.1; user adds 9.9.9.9. Both reach the kernel.
        std::fs::write(
            root.join("default/00-base.yaml"),
            "rules:\n  - name: base\n    match: { host: \"1.1.1.1\" }\n    action: allow\ndefault: deny\n",
        )
        .unwrap();
        std::fs::write(
            root.join("user/10-mine.yaml"),
            "rules:\n  - name: mine\n    match: { host: \"9.9.9.9\" }\n    action: allow\ndefault: deny\n",
        )
        .unwrap();

        let o = Opt {
            policy: None,
            policy_dir: Some(root.clone()),
            cgroup_path: "/sys/fs/cgroup/pasu-agent".into(),
            refresh_secs: 30,
            admin_socket: None,
            #[cfg(feature = "journal")]
            journal: None,
            #[cfg(feature = "journal")]
            journal_limit: 1,
            #[cfg(feature = "otel")]
            otlp_endpoint: None,
            #[cfg(feature = "otel")]
            otlp_token_file: None,
        };
        let cfg = load(o).unwrap();
        let mut ips = cfg.allow.clone();
        ips.sort();
        assert_eq!(
            ips,
            vec![
                std::net::Ipv4Addr::new(1, 1, 1, 1),
                std::net::Ipv4Addr::new(9, 9, 9, 9)
            ]
        );
    }

    #[test]
    fn requires_exactly_one_policy_source() {
        let o = Opt {
            policy: None,
            policy_dir: None,
            cgroup_path: "/sys/fs/cgroup/pasu-agent".into(),
            refresh_secs: 30,
            admin_socket: None,
            #[cfg(feature = "journal")]
            journal: None,
            #[cfg(feature = "journal")]
            journal_limit: 1,
            #[cfg(feature = "otel")]
            otlp_endpoint: None,
            #[cfg(feature = "otel")]
            otlp_token_file: None,
        };
        assert!(load(o).is_err());
    }
}
