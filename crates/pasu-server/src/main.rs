use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use pasu_server::account::{self, Gate};
use pasu_server::alert::{self, Alerter};
use pasu_server::api::{router, App};
use pasu_server::backup::{self, Backups};
use pasu_server::bus::{lock, Bus};
use pasu_server::config::{Config, Start};
use pasu_server::correlate;
use pasu_server::event::Millis;
use pasu_server::health::{self, Health};
use pasu_server::respond::{self, Responder};
use pasu_server::retain::{self, Retention};
use pasu_server::retry::Lines;
use pasu_server::setup::Current;
use pasu_server::store::{restore, Reader, Store};
use pasu_server::token::Token;
use pasu_server::{log, stamp, webhook, worker};
use serde_json::json;
use tokio::sync::{watch, Notify};

#[derive(Parser)]
#[command(version, about = "Receives, normalizes and correlates security events")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server.
    Serve {
        #[arg(long)]
        config: PathBuf,
    },
    /// Read the configuration and every connector bundle, then exit.
    Check {
        #[arg(long)]
        config: PathBuf,
    },
    /// Take bundles from their directories, also those that were changed over
    /// the API. The server must be stopped.
    Import {
        #[arg(long)]
        config: PathBuf,
        /// Only this one of those that were changed over the API. Can be given
        /// several times.
        #[arg(long)]
        connector: Vec<String>,
    },
    /// Write the bundles that a stopped server uses, each to a new directory.
    Export {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        to: PathBuf,
    },
    /// Copy the database, also while a server uses it, and check the copy.
    Backup {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        to: PathBuf,
    },
    /// Give the room that removed records left back to the disk. Stop the server
    /// first.
    Compact {
        #[arg(long)]
        config: PathBuf,
    },
    /// Put a backup where the configuration expects the database. The server
    /// must be stopped. A database that is there stays under another name.
    Restore {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        from: PathBuf,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Serve { config } => serve(&load(&config)?),
        Command::Check { config } => {
            let config = load(&config)?;
            let Start { setup, .. } = start(&config, None, |_| false)?;
            config.heartbeat().map_err(|error| anyhow!(error))?;
            config.alerts().map_err(|error| anyhow!(error))?;
            println!(
                "{} connectors, {} rules: ok",
                setup.sources.len(),
                setup.correlation.rules().len()
            );
            for one in setup.playbooks.automatic() {
                let actions = match &one.actions[..] {
                    [] => "asks no connector".to_owned(),
                    actions => format!("asks for {}", actions.join(", ")),
                };
                println!("runs without approval: {}, {actions}", one.name);
            }
            for warning in setup.warnings {
                println!("warning: {warning}");
            }
            Ok(())
        }
        Command::Import { config, connector } => {
            let config = load(&config)?;
            let mut store = Store::open(&config.database).context("the database")?;
            let take = |name: &str| connector.is_empty() || connector.iter().any(|one| one == name);
            let start = start(&config, Some(&store), take)?;
            if let Some(unknown) = connector
                .iter()
                .find(|name| !start.setup.sources.contains_key(*name))
            {
                bail!("no connector is named `{unknown}`");
            }
            start.save(&mut store, log::now())?;
            for (name, _) in &start.taken {
                println!("{name}: taken");
            }
            println!(
                "{} of {} changed",
                start.taken.len(),
                start.setup.sources.len()
            );
            Ok(())
        }
        Command::Export { config, to } => {
            let config = load(&config)?;
            let store = Store::open(&config.database).context("the database")?;
            std::fs::create_dir_all(&to).with_context(|| to.display().to_string())?;
            for name in store.newest_revisions()?.into_keys() {
                let Some((revision, files)) = store.revision(&name)? else {
                    continue;
                };
                if files.is_empty() {
                    continue;
                }
                let directory = to.join(&name);
                files
                    .write(&directory)
                    .with_context(|| directory.display().to_string())?;
                println!("{name}: revision {}", revision.number);
            }
            Ok(())
        }
        Command::Backup { config, to } => {
            let reader = Reader::open(&load(&config)?.database).context("the database")?;
            reader.copy(&to, log::now()).context("the copy")
        }
        Command::Compact { config } => {
            let mut store = Store::open(&load(&config)?.database).context("the database")?;
            let before = store.size()?.bytes;
            store.compact()?;
            println!("{before} bytes before, {} after", store.size()?.bytes);
            Ok(())
        }
        Command::Restore { config, from } => {
            let started = Instant::now();
            let done = restore(&from, &load(&config)?.database, log::now())?;
            println!(
                "{} bytes in {:.1} s, records until {}",
                done.bytes,
                started.elapsed().as_secs_f64(),
                stamp::short(done.backup_at)
            );
            if let Some(path) = done.replaced {
                println!("the database that was there: {}", path.display());
            }
            Ok(())
        }
    }
}

fn load(path: &std::path::Path) -> Result<Config> {
    Config::load(path).map_err(|error| anyhow!(error))
}

fn start(config: &Config, store: Option<&Store>, take: impl Fn(&str) -> bool) -> Result<Start> {
    let start = config.start(&token(config)?, store, take);
    start.map_err(|error| anyhow!(error))
}

fn token(config: &Config) -> Result<Token> {
    Token::from_file(&config.api_token_file).map_err(|error| anyhow!(error))
}

#[tokio::main]
async fn serve(config: &Config) -> Result<()> {
    let mut store = Store::open(&config.database).context("the database")?;
    let restored = store.settle_restored(log::now()).context("the backup")?;
    let start = start(config, Some(&store), |_| false)?;
    let heartbeat = config.heartbeat().map_err(|error| anyhow!(error))?;
    let endpoint = config.alerts().map_err(|error| anyhow!(error))?;
    // Before the first request can come: the hash takes time. The password is
    // known, so others must not reach the server.
    let first = if config.behind_tls_proxy {
        None
    } else {
        account::add_first(&mut store, log::now()).map_err(|error| anyhow!(error))?
    };
    let store = Arc::new(Mutex::new(store));
    let bus = Bus::new(Arc::clone(&store), config.max_pending);

    // Before the work: a server that cannot start asks no connector to act.
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("listen on {}", config.listen))?;
    log::info(
        "listening",
        json!({"address": listener.local_addr()?.to_string()}),
    );
    if let Some(restored) = restored {
        log::info(
            "the database is a backup",
            json!({"backup_at": restored.backup_at}),
        );
    }
    if let Some(first) = first {
        log::info(
            "the first account was added",
            json!({"account": first.number, "name": first.name}),
        );
    }
    start
        .save(&mut lock(&store), log::now())
        .context("the bundles")?;
    for name in &start.setup.passed_over {
        log::info(
            "the directory has other files than the server uses",
            json!({"connector": name}),
        );
    }
    let current = Arc::new(Current::new(start.setup));
    let (stop, stopped) = watch::channel(false);
    let normalized = Arc::new(Notify::new());
    let health = Arc::new(Health::default());
    let normalizer = tokio::spawn(worker::normalize(
        bus.clone(),
        Arc::clone(&current),
        Arc::clone(&normalized),
        Arc::clone(&health),
        stopped.clone(),
    ));
    let correlator = tokio::spawn(correlate::run(
        Arc::clone(&current),
        Arc::clone(&store),
        Arc::clone(&normalized),
        Arc::clone(&health),
        stopped.clone(),
    ));
    let retention = Retention::new(
        Arc::clone(&store),
        Arc::clone(bus.space()),
        Millis::from(config.retention_days) * retain::DAY,
    );
    let retainer = tokio::spawn(retain::run(
        retention,
        Arc::clone(&current),
        config.database.clone(),
        Arc::clone(&health),
        stopped.clone(),
    ));
    let client = webhook::client().context("the client for requests")?;
    let wake = Arc::new(Notify::new());
    let lines = Arc::new(Lines::default());
    let responder = tokio::spawn(respond::run(
        Arc::new(Responder {
            store: Arc::clone(&store),
            current: Arc::clone(&current),
            client: client.clone(),
            health: Arc::clone(&health),
            lines: Arc::clone(&lines),
        }),
        Arc::clone(&wake),
        stopped.clone(),
    ));
    let started_at = log::now();
    let backups = Arc::new(Backups::default());
    if let Some(plan) = config.backup() {
        // Ends by itself: a copy that is not finished is never used.
        tokio::spawn(backup::run(plan, Arc::clone(&backups), stopped.clone()));
    }
    let alerter = tokio::spawn(alert::run(
        Arc::new(Alerter {
            store: Arc::clone(&store),
            current: Arc::clone(&current),
            space: Arc::clone(bus.space()),
            health: Arc::clone(&health),
            backups: Arc::clone(&backups),
            endpoint,
            client: client.clone(),
            started_at,
        }),
        stopped.clone(),
    ));
    if let Some(heartbeat) = heartbeat {
        // Ends by itself: a signal that is under way changes nothing here.
        tokio::spawn(health::run(Arc::clone(&health), heartbeat, client, stopped));
    }

    let app = Arc::new(App {
        store,
        bus,
        current,
        respond: wake,
        correlate: normalized,
        token: token(config)?,
        gate: Gate::default(),
        health,
        lines,
        backups,
        started_at,
    });
    axum::serve(listener, router(app))
        .with_graceful_shutdown(terminated())
        .await?;

    // New records are refused by now. The batch in work is finished first.
    let _ = stop.send(true);
    normalizer.await.context("normalization")?;
    correlator.await.context("correlation")?;
    responder.await.context("playbooks")?;
    retainer.await.context("retention")?;
    alerter.await.context("alerts")?;
    log::info("stopped", json!({}));
    Ok(())
}

async fn terminated() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = interrupt => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = interrupt.await;
}
