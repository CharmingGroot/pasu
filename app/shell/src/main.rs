//! The window of the desktop app. It keeps the connection to the server and
//! shows screens that are a part of this program.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(target_os = "macos")]
mod menu;
mod saved;
mod server;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use serde::Serialize;
use server::{Approval, Bundle, Decision, Files, Problem, Resource, Server, Step};
use tauri::{Manager, State};

/// The server in use. A server given on the command line is not saved.
#[derive(Default)]
struct Connection {
    server: Mutex<Option<Arc<Server>>>,
    directory: PathBuf,
}

impl Connection {
    fn get(&self) -> Option<Arc<Server>> {
        self.server
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set(&self, server: Option<Server>) {
        *self.server.lock().unwrap_or_else(PoisonError::into_inner) = server.map(Arc::new);
    }
}

#[derive(Serialize)]
struct Known {
    address: Option<String>,
    connected: bool,
}

#[tauri::command]
fn known(connection: State<'_, Connection>) -> Known {
    let server = connection.get();
    Known {
        connected: server.is_some(),
        address: server
            .map(|server| server.address().to_owned())
            .or_else(|| saved::address(&connection.directory)),
    }
}

#[tauri::command]
async fn connect(
    connection: State<'_, Connection>,
    address: String,
    token: String,
) -> Result<(), Problem> {
    let directory = connection.directory.clone();
    let server = blocking(move || {
        let server = Server::new(&address, &token)?;
        server.check()?;
        saved::store(&directory, &server)?;
        Ok(server)
    })
    .await?;
    connection.set(Some(server));
    Ok(())
}

#[tauri::command]
async fn disconnect(connection: State<'_, Connection>) -> Result<(), Problem> {
    if let Some(server) = connection.get() {
        blocking(move || saved::forget(server.address())).await?;
    }
    connection.set(None);
    Ok(())
}

#[tauri::command]
async fn read(connection: State<'_, Connection>, resource: Resource) -> Result<String, Problem> {
    let server = connection.get().ok_or(Problem::NotConnected)?;
    blocking(move || server.read(resource)).await
}

#[tauri::command]
async fn change(connection: State<'_, Connection>, number: i64, step: Step) -> Result<(), Problem> {
    let server = connection.get().ok_or(Problem::NotConnected)?;
    blocking(move || server.change(number, &step)).await
}

#[tauri::command]
async fn automate(connection: State<'_, Connection>, stopped: bool) -> Result<(), Problem> {
    let server = connection.get().ok_or(Problem::NotConnected)?;
    blocking(move || server.automate(stopped)).await
}

#[tauri::command]
async fn start(
    connection: State<'_, Connection>,
    number: i64,
    approval: Approval,
) -> Result<(), Problem> {
    let server = connection.get().ok_or(Problem::NotConnected)?;
    blocking(move || server.start(number, &approval)).await
}

#[tauri::command]
async fn decide(
    connection: State<'_, Connection>,
    number: i64,
    run: i64,
    step: i64,
    decision: Decision,
) -> Result<(), Problem> {
    let server = connection.get().ok_or(Problem::NotConnected)?;
    blocking(move || server.decide(number, run, step, &decision)).await
}

#[tauri::command]
async fn check(
    connection: State<'_, Connection>,
    connector: String,
    files: Files,
) -> Result<String, Problem> {
    let server = connection.get().ok_or(Problem::NotConnected)?;
    blocking(move || server.check_bundle(&connector, &files)).await
}

#[tauri::command]
async fn apply(
    connection: State<'_, Connection>,
    connector: String,
    bundle: Bundle,
) -> Result<(), Problem> {
    let server = connection.get().ok_or(Problem::NotConnected)?;
    blocking(move || server.apply_bundle(&connector, &bundle)).await
}

async fn blocking<T, F>(work: F) -> Result<T, Problem>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, Problem> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|_| Problem::Failed)?
}

/// Reads `--address <url> --token-file <file>`, for a server on this computer.
fn from_arguments(mut arguments: impl Iterator<Item = String>) -> Result<Option<Server>, String> {
    let (mut address, mut file) = (None, None);
    while let Some(argument) = arguments.next() {
        let value = match argument.as_str() {
            "--address" => &mut address,
            "--token-file" => &mut file,
            _ => return Err(format!("unknown argument `{argument}`")),
        };
        *value = Some(
            arguments
                .next()
                .ok_or_else(|| format!("`{argument}` needs a value"))?,
        );
    }
    match (address, file) {
        (None, None) => Ok(None),
        (Some(address), Some(file)) => {
            let token =
                std::fs::read_to_string(&file).map_err(|error| format!("{file}: {error}"))?;
            Server::new(&address, &token)
                .map(Some)
                .map_err(|problem| format!("cannot use the server: {problem:?}"))
        }
        _ => Err("`--address` and `--token-file` belong together".to_owned()),
    }
}

fn main() {
    let given = match from_arguments(std::env::args().skip(1)) {
        Ok(given) => given,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    };
    let app = tauri::Builder::default();
    #[cfg(target_os = "macos")]
    let app = app
        .menu(menu::new)
        .on_menu_event(|app, event| menu::chosen(app, event.id().as_ref()));
    app.invoke_handler(tauri::generate_handler![
        known, connect, disconnect, read, change, automate, start, decide, check, apply
    ])
    .setup(move |app| {
        let directory = app.path().app_config_dir()?;
        // Without the keychain, the app asks for the token.
        let server = given.or_else(|| saved::load(&directory).ok().flatten());
        app.manage(Connection {
            server: Mutex::new(server.map(Arc::new)),
            directory,
        });
        Ok(())
    })
    .run(tauri::generate_context!())
    .expect("the window could not be opened");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_on_the_command_line_needs_both_arguments() {
        let read = |arguments: &[&str]| {
            from_arguments(arguments.iter().map(|one| (*one).to_owned()))
                .map(|server| server.is_some())
        };
        assert_eq!(read(&[]), Ok(false));
        for arguments in [
            &["--address", "http://127.0.0.1:1"][..],
            &["--token-file", "/none"],
            &["--address"],
            &["-psn_0_1"],
        ] {
            assert!(read(arguments).is_err(), "{arguments:?}");
        }
    }
}
