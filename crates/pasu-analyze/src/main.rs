use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use pasu_analyze::{
    anchoring, anchoring_line, chain, chain_line, chain_passes, report, summary, Input, OTLP_SOURCE,
};
use pasu_correlation::{analyze, Limits, Trust};

/// Read stored pasu records and print what they establish. Nothing here can
/// change a guard verdict: inputs are opened read-only.
#[derive(Debug, Parser)]
#[clap(version, about)]
struct Opt {
    #[clap(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Compute per-run relations from run record files and journals.
    Replay(Replay),
    /// Check the hash chain of a journal. Exits with 1 when a record was
    /// changed or removed, or when the head differs from --expect-head.
    Verify(Verify),
}

#[derive(Debug, clap::Args)]
struct Verify {
    /// A journal database written by a guard. Opened read-only.
    #[clap(
        long,
        value_name = "DB",
        required_unless_present = "events",
        conflicts_with = "events"
    )]
    journal: Option<PathBuf>,
    /// A run record file written by `pasu run --events`, checked against its
    /// companion file `FILE.chain`. Both are opened read-only. A file with
    /// no companion fails the check: its rows can be read and nothing about
    /// them can be confirmed.
    #[clap(long, value_name = "FILE")]
    events: Option<PathBuf>,
    /// The head printed by an earlier check and kept outside the journal's
    /// reach. Without it, a rewrite of the whole file passes.
    #[clap(long, value_name = "HEX")]
    expect_head: Option<String>,
    /// An anchor written earlier by --export-anchor and kept where the
    /// journal's writer cannot change it. The journal must still hold the
    /// anchored point. Records after it are not covered.
    #[clap(long, value_name = "FILE")]
    anchor: Option<PathBuf>,
    /// Write an anchor for the newest verified record to a new file. Nothing
    /// is written unless every check passes, and an existing file is never
    /// replaced. Move the file out of reach of the journal's writer: left
    /// beside the journal it anchors nothing.
    #[clap(long, value_name = "FILE")]
    export_anchor: Option<PathBuf>,
    #[clap(long, value_enum, default_value_t = Format::Text)]
    format: Format,
}

#[derive(Debug, clap::Args)]
struct Replay {
    /// A run record file written by `pasu run --events`. Repeatable.
    #[clap(long, value_name = "FILE")]
    events: Vec<PathBuf>,
    /// A journal database written by a guard. Read without moving its
    /// cursor. Repeatable.
    #[clap(long, value_name = "DB")]
    journal: Vec<PathBuf>,
    /// An OpenTelemetry trace export in OTLP/JSON: one JSON object with
    /// `resourceSpans`, in UTF-8. Tool executions (`execute_tool` spans of
    /// semantic-conventions-genai 0.1.0) become tool requests of the source
    /// `app.otlp`. They are application claims and confirm nothing. A file
    /// over 16 MiB, or files over 64 MiB together, are refused. Repeatable.
    /// Needs --otlp-collected-unix-ns.
    #[clap(long, value_name = "FILE", requires = "otlp_collected_unix_ns")]
    otlp_json: Vec<PathBuf>,
    /// When the OTLP/JSON files were collected, in nanoseconds since the Unix
    /// epoch. An export does not record it, and a span's own time or the
    /// present moment is not used in its place.
    #[clap(long, value_name = "NS")]
    otlp_collected_unix_ns: Option<u64>,
    /// A record source whose run start and end records are trusted as run
    /// lifetimes. Authenticate the files before naming their source here.
    #[clap(long, value_name = "SOURCE", default_value = "pasu.run")]
    launcher: Vec<String>,
    /// A record source trusted to record one worker lifetime per tool call.
    /// None by default.
    #[clap(long, value_name = "SOURCE")]
    broker: Vec<String>,
    /// The most records analyzed. The rest are reported as left out.
    #[clap(long, default_value_t = 100_000)]
    limit: usize,
    /// A file of chainette rules, evaluated over each run by itself. Only
    /// host records confirmed as part of the run are used. A match raises no
    /// level of the other results. Repeatable.
    #[cfg(feature = "rules")]
    #[clap(long, value_name = "FILE")]
    rules: Vec<PathBuf>,
    /// A moldette configuration that gives the records of a run tags and
    /// values for the rules. It reads `kind`, `path`, `host` and `port`.
    #[cfg(feature = "rules")]
    #[clap(long, value_name = "FILE", requires = "rules")]
    classify: Option<PathBuf>,
    /// The most comparisons one rule may need in one run. A rule over it has
    /// no result and is reported as skipped.
    #[cfg(feature = "rules")]
    #[clap(
        long,
        value_name = "N",
        default_value_t = 1_000_000,
        requires = "rules"
    )]
    rule_comparisons: u64,
    #[clap(long, value_enum, default_value_t = Format::Text)]
    format: Format,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
}

/// Write `anchor` to a new file. An existing file is never replaced.
fn export(path: &std::path::Path, anchor: &pasu_journal::Anchor) -> anyhow::Result<()> {
    use anyhow::Context as _;
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create anchor {}", path.display()))?;
    file.write_all(anchor.encode().as_bytes())
        .with_context(|| format!("write anchor {}", path.display()))
}

const EXPORTED: &str = "anchor written. It is independent only once it is kept out of reach of \
                        the file's writer.";
const NOT_EXPORTED: &str = "no anchor written: the checks did not pass.";

/// `verify --events`: a run record file against its companion file.
fn verify_events(
    opt: &Verify,
    events: &std::path::Path,
    given: Option<&pasu_journal::Anchor>,
) -> anyhow::Result<bool> {
    use anyhow::Context as _;
    use pasu_analyze::run_chain;
    use pasu_journal::Anchoring;

    let checked = run_chain::check(events)?;
    let expected = opt.expect_head.as_deref();
    // None for an unstable read: no relation to the anchor is stated.
    let found = given.and_then(|anchor| checked.compare(anchor));
    let passes = checked.passes(expected)
        && given.is_none_or(|_| matches!(found, Some(Anchoring::Matches { .. })));
    let mut exported = false;
    if let (Some(path), true) = (&opt.export_anchor, passes) {
        let anchor = checked.anchor().context("an intact pair has an anchor")?;
        export(path, &anchor)?;
        exported = true;
    }
    match opt.format {
        Format::Json => {
            let mut out = run_chain::report(&checked);
            out["passes"] = passes.into();
            out["expected_head"] = expected.into();
            out["anchor"] = match (&found, given) {
                (Some(found), _) => anchoring(found),
                (None, Some(_)) => serde_json::json!({"status": "not_compared"}),
                (None, None) => serde_json::Value::Null,
            };
            out["exported"] = exported.into();
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Format::Text => {
            println!("{}", run_chain::line(&checked, expected));
            match (&found, given) {
                (Some(found), _) => println!("{}", anchoring_line(found)),
                (None, Some(_)) => {
                    println!("anchor not compared: the pair did not hold still.");
                }
                (None, None) => {}
            }
            if exported {
                println!("{EXPORTED}");
            } else if opt.export_anchor.is_some() {
                println!("{NOT_EXPORTED}");
            }
        }
    }
    Ok(passes)
}

fn verify(opt: &Verify) -> anyhow::Result<bool> {
    use anyhow::Context as _;
    use pasu_journal::{Anchor, Anchoring, Reader};

    let given = match &opt.anchor {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("read anchor {}", path.display()))?;
            Some(Anchor::parse(&text).with_context(|| format!("anchor {}", path.display()))?)
        }
        None => None,
    };
    if let Some(events) = &opt.events {
        return verify_events(opt, events, given.as_ref());
    }
    let journal = opt.journal.as_deref().context("--journal or --events")?;
    let context = || format!("check journal {}", journal.display());
    let reader = Reader::open(journal).with_context(context)?;
    // The chain and the anchored point are read from one snapshot.
    let (checked, found) = match &given {
        Some(anchor) => {
            let (checked, found) = reader.verify_against(anchor).with_context(context)?;
            (checked, Some(found))
        }
        None => (reader.verify().with_context(context)?, None),
    };
    let expected = opt.expect_head.as_deref();
    let passes = chain_passes(&checked, expected)
        && found
            .as_ref()
            .is_none_or(|found| matches!(found, Anchoring::Matches { .. }));
    let mut exported = false;
    if let (Some(path), true) = (&opt.export_anchor, passes) {
        let anchor = checked.anchor().context("an intact chain has an anchor")?;
        export(path, &anchor)?;
        exported = true;
    }
    match opt.format {
        Format::Json => {
            let mut out = chain(&checked);
            out["passes"] = passes.into();
            out["expected_head"] = expected.into();
            out["anchor"] = found.as_ref().map(anchoring).into();
            out["exported"] = exported.into();
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Format::Text => {
            println!("{}", chain_line(&checked, expected));
            if let Some(found) = &found {
                println!("{}", anchoring_line(found));
            }
            if exported {
                println!("{EXPORTED}");
            } else if opt.export_anchor.is_some() {
                println!("{NOT_EXPORTED}");
            }
        }
    }
    Ok(passes)
}

fn main() -> anyhow::Result<()> {
    use anyhow::Context as _;
    let opt = match Opt::parse().command {
        Command::Replay(opt) => opt,
        Command::Verify(opt) => {
            if !verify(&opt)? {
                std::process::exit(1);
            }
            return Ok(());
        }
    };
    anyhow::ensure!(
        !opt.events.is_empty() || !opt.journal.is_empty() || !opt.otlp_json.is_empty(),
        "nothing to read: pass --events, --journal or --otlp-json"
    );
    // What an application exported is never a launcher's or a broker's word.
    anyhow::ensure!(
        opt.otlp_json.is_empty()
            || !opt
                .launcher
                .iter()
                .chain(&opt.broker)
                .any(|source| source == OTLP_SOURCE),
        "{OTLP_SOURCE} is the source of OTLP/JSON input and cannot be a --launcher or a --broker"
    );
    // Checked before any input is opened: one time is given for every file.
    let collected = opt
        .otlp_collected_unix_ns
        .map(pasu_analyze::otlp_collected)
        .transpose()?;
    #[cfg(feature = "rules")]
    let rules = match opt.rules.as_slice() {
        [] => None,
        paths => {
            let classifier = opt
                .classify
                .as_deref()
                .map(pasu_analyze::classify::Classifier::read)
                .transpose()?;
            let rules = pasu_analyze::rules::Rules::read(paths, opt.rule_comparisons)?;
            Some(rules.with_classifier(classifier))
        }
    };
    let mut input = Input::default();
    for path in &opt.events {
        input.read_events(path)?;
    }
    for path in &opt.journal {
        input.read_journal(path)?;
    }
    for path in &opt.otlp_json {
        let collected = collected.context("--otlp-json needs --otlp-collected-unix-ns")?;
        input.read_otlp(path, collected.ns)?;
    }
    let launchers: Vec<&str> = opt.launcher.iter().map(String::as_str).collect();
    let brokers: Vec<&str> = opt.broker.iter().map(String::as_str).collect();
    let analysis = analyze(
        &input.records,
        Trust {
            launchers: &launchers,
            brokers: &brokers,
        },
        Limits { records: opt.limit },
    );
    #[cfg(feature = "rules")]
    let findings = rules
        .map(|rules| rules.evaluate(&input.records, &analysis, input.whole()))
        .transpose()?;
    match opt.format {
        Format::Json => {
            #[cfg_attr(not(feature = "rules"), allow(unused_mut))]
            let mut out = report(&input, &analysis);
            // Absent without --rules, so a replay prints what it always did.
            #[cfg(feature = "rules")]
            if let Some(findings) = findings {
                out["rule_findings"] = findings;
            }
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Format::Text => {
            print!("{}", summary(&input, &analysis));
            #[cfg(feature = "rules")]
            if let Some(findings) = &findings {
                print!("{}", pasu_analyze::rules::summary(findings));
            }
        }
    }
    Ok(())
}
