use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use pasu_analyze::{report, summary, Input};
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
    #[clap(long, value_enum, default_value_t = Format::Text)]
    format: Format,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
}

fn main() -> anyhow::Result<()> {
    let Command::Replay(opt) = Opt::parse().command;
    anyhow::ensure!(
        !opt.events.is_empty() || !opt.journal.is_empty(),
        "nothing to read: pass --events or --journal"
    );
    let mut input = Input::default();
    for path in &opt.events {
        input.read_events(path)?;
    }
    for path in &opt.journal {
        input.read_journal(path)?;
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
    match opt.format {
        Format::Json => println!(
            "{}",
            serde_json::to_string_pretty(&report(&input, &analysis))?
        ),
        Format::Text => print!("{}", summary(&input, &analysis)),
    }
    Ok(())
}
