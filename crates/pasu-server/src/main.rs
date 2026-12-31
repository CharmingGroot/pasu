use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use pasu_server::api::{router, App};
use pasu_server::bus::{lock, Bus};
use pasu_server::config::Config;
use pasu_server::correlate::{self, Correlation};
use pasu_server::names::Names;
use pasu_server::respond::{self, Responder};
use pasu_server::store::{restore, verify, Store};
use pasu_server::token::Token;
use pasu_server::{log, webhook, worker};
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
    /// Copy the database of a stopped server and check the copy.
    Backup {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        to: PathBuf,
    },
    /// Put a backup where the configuration expects the database.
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
            let api = token(&config)?;
            let sources = config.sources(&api).map_err(|error| anyhow!(error))?;
            let detector = Config::detector(&sources).map_err(|error| anyhow!(error))?;
            println!(
                "{} connectors, {} event kinds in rules: ok",
                sources.len(),
                detector.kinds().len()
            );
            for source in sources.values() {
                for warning in source.connector.warnings() {
                    println!("warning: {}: {warning}", source.connector.name());
                }
            }
            let (playbooks, warnings) =
                Config::playbooks(&sources, &detector).map_err(|error| anyhow!(error))?;
            for one in playbooks.automatic() {
                let actions = match &one.actions[..] {
                    [] => "asks no connector".to_owned(),
                    actions => format!("asks for {}", actions.join(", ")),
                };
                println!("runs without approval: {}, {actions}", one.name);
            }
            let connectors = sources.values().map(|source| &source.connector);
            let (_, more) = Names::new(connectors, &detector.rules(), &playbooks);
            for warning in warnings.into_iter().chain(more) {
                println!("warning: {warning}");
            }
            Ok(())
        }
        Command::Backup { config, to } => {
            let database = load(&config)?.database;
            verify(&database).context("the database")?;
            Store::open(&database)?.backup(&to)?;
            Ok(())
        }
        Command::Restore { config, from } => Ok(restore(&from, &load(&config)?.database)?),
    }
}

fn load(path: &std::path::Path) -> Result<Config> {
    Config::load(path).map_err(|error| anyhow!(error))
}

fn token(config: &Config) -> Result<Token> {
    Token::from_file(&config.api_token_file).map_err(|error| anyhow!(error))
}

#[tokio::main]
async fn serve(config: &Config) -> Result<()> {
    let token = token(config)?;
    let sources = Arc::new(config.sources(&token).map_err(|error| anyhow!(error))?);
    let detector = Config::detector(&sources).map_err(|error| anyhow!(error))?;
    let connectors = sources.values().map(|source| &source.connector);
    let (playbooks, _) = Config::playbooks(&sources, &detector).map_err(|error| anyhow!(error))?;
    let (names, _) = Names::new(connectors, &detector.rules(), &playbooks);
    let playbooks = Arc::new(playbooks);
    let correlation = Arc::new(Correlation::new(detector, config.lateness_seconds));
    let store = Store::open(&config.database).context("the database")?;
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
    lock(&store)
        .set_automatic(&playbooks.automatic(), log::now())
        .context("the automatic playbooks")?;
    let (stop, stopped) = watch::channel(false);
    let normalized = Arc::new(Notify::new());
    let normalizer = tokio::spawn(worker::normalize(
        bus.clone(),
        Arc::clone(&sources),
        Arc::clone(&normalized),
        stopped.clone(),
    ));
    let correlator = tokio::spawn(correlate::run(
        Arc::clone(&correlation),
        Arc::clone(&store),
        normalized,
        stopped.clone(),
    ));
    let wake = Arc::new(Notify::new());
    let responder = tokio::spawn(respond::run(
        Arc::new(Responder {
            store: Arc::clone(&store),
            sources: Arc::clone(&sources),
            playbooks: Arc::clone(&playbooks),
            client: webhook::client().context("the client for actions")?,
        }),
        Arc::clone(&wake),
        stopped,
    ));

    let app = Arc::new(App {
        store,
        bus,
        sources,
        correlation,
        names,
        playbooks,
        respond: wake,
        token,
        started_at: log::now(),
    });
    axum::serve(listener, router(app))
        .with_graceful_shutdown(terminated())
        .await?;

    // New records are refused by now. The batch in work is finished first.
    let _ = stop.send(true);
    normalizer.await.context("normalization")?;
    correlator.await.context("correlation")?;
    responder.await.context("playbooks")?;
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
