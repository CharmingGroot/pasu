//! The window of the desktop app. It keeps the connection to the server and
//! shows screens that are a part of this program.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg_attr(not(target_os = "macos"), path = "no_centre.rs")]
mod centre;
#[cfg(target_os = "macos")]
mod menu;
mod notice;
mod saved;
mod server;
mod update;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use notice::{Notices, Settings, Target, Topic};
use serde::{Deserialize, Serialize};
use server::{
    Added, Approval, Bundle, Credentials, Decision, Files, Problem, Resource, Sample, Server, Step,
};
use tauri::{AppHandle, Manager, State};
use update::Version;

/// Where the server listens when its configuration does not say otherwise.
const ADDRESS: &str = "http://127.0.0.1:8787";

/// The session in use.
struct Connection {
    server: Mutex<Option<Arc<Server>>>,
    address: String,
    /// Not with an address from the command line, which is for a trial.
    saves: bool,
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

/// What the page knows about the session.
#[derive(Serialize)]
struct Known {
    name: Option<String>,
    connected: bool,
}

#[tauri::command]
fn known(connection: State<'_, Connection>) -> Known {
    if let Some(server) = connection.get() {
        return Known::of(&server);
    }
    Known {
        name: saved::name(&connection.directory),
        connected: false,
    }
}

impl Known {
    fn of(server: &Server) -> Self {
        Self {
            name: Some(server.name().to_owned()),
            connected: true,
        }
    }
}

/// What the API token is given for.
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Purpose {
    Add,
    Reset,
}

#[derive(Deserialize)]
struct Permission {
    purpose: Purpose,
    token: String,
}

/// Signs in, with the API token after making the account or replacing its
/// password.
#[tauri::command]
async fn sign_in(
    connection: State<'_, Connection>,
    credentials: Credentials,
    permission: Option<Permission>,
) -> Result<Known, Problem> {
    let address = connection.address.clone();
    let directory = connection.saves.then(|| connection.directory.clone());
    let server = blocking(move || {
        let server = Server::at(&address)?;
        server.check()?;
        if let Some(Permission { purpose, token }) = permission {
            match purpose {
                Purpose::Add => server.add_account(&token, &credentials)?,
                Purpose::Reset => server.reset_password(&token, &credentials)?,
            }
        }
        let server = server.sign_in(&credentials)?;
        if let Some(directory) = directory {
            saved::store(&directory, &server)?;
        }
        Ok(server)
    })
    .await?;
    let known = Known::of(&server);
    connection.set(Some(server));
    Ok(known)
}

/// Also without an answer from the server: the token is gone from here.
#[tauri::command]
async fn sign_out(connection: State<'_, Connection>) -> Result<(), Problem> {
    if let Some(server) = connection.get() {
        let saved = connection.saves;
        blocking(move || {
            if saved {
                saved::forget(server.address())?;
            }
            let _ = server.sign_out();
            Ok(())
        })
        .await?;
    }
    connection.set(None);
    Ok(())
}

#[tauri::command]
async fn change_password(
    connection: State<'_, Connection>,
    current: String,
    password: String,
) -> Result<(), Problem> {
    let server = connection.get().ok_or(Problem::NotConnected)?;
    blocking(move || server.change_password(&current, &password)).await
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

/// Where a connector of the server is reached, for the person who sets up its
/// sender. The page cannot ask for another one.
#[tauri::command]
fn address(connection: State<'_, Connection>) -> Result<String, Problem> {
    let server = connection.get().ok_or(Problem::NotConnected)?;
    Ok(server.address().to_owned())
}

#[tauri::command]
async fn draft(connection: State<'_, Connection>, sample: Sample) -> Result<String, Problem> {
    let server = connection.get().ok_or(Problem::NotConnected)?;
    blocking(move || server.draft(&sample)).await
}

#[tauri::command]
async fn add_connector(connection: State<'_, Connection>, added: Added) -> Result<String, Problem> {
    let server = connection.get().ok_or(Problem::NotConnected)?;
    blocking(move || server.add_connector(&added)).await
}

#[tauri::command]
async fn replace_token(
    connection: State<'_, Connection>,
    connector: String,
) -> Result<String, Problem> {
    let server = connection.get().ok_or(Problem::NotConnected)?;
    blocking(move || server.replace_token(&connector)).await
}

#[tauri::command]
async fn remove_connector(
    connection: State<'_, Connection>,
    connector: String,
) -> Result<(), Problem> {
    let server = connection.get().ok_or(Problem::NotConnected)?;
    blocking(move || server.remove_connector(&connector)).await
}

/// The newer version that the page was told of.
#[derive(Default)]
struct Newer(Mutex<Option<Version>>);

#[tauri::command]
async fn newer(known: State<'_, Newer>) -> Result<Option<String>, Problem> {
    let found = blocking(update::newer).await?;
    *known.0.lock().unwrap_or_else(PoisonError::into_inner) = found;
    Ok(found.map(|version| version.to_string()))
}

/// Opens the page to download it. The page of the app names no address.
#[tauri::command]
async fn download(known: State<'_, Newer>) -> Result<(), Problem> {
    let version = *known.0.lock().unwrap_or_else(PoisonError::into_inner);
    let version = version.ok_or(Problem::Failed)?;
    blocking(move || update::open_page(version)).await
}

#[tauri::command]
async fn notices(app: AppHandle) -> Result<Settings, Problem> {
    blocking(move || Ok(app.state::<Notices>().settings())).await
}

#[tauri::command]
async fn mute(app: AppHandle, topic: Topic, off: bool) -> Result<(), Problem> {
    blocking(move || app.state::<Notices>().mute(topic, off)).await
}

/// Lets a person allow notifications, where the system has the switch.
#[tauri::command]
async fn permit() -> Result<(), Problem> {
    blocking(centre::permit).await
}

/// The notice that was pressed, once.
#[tauri::command]
fn opened(notices: State<'_, Notices>) -> Option<Target> {
    notices.opened()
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

/// Reads `--address <url>`, for a server that is not saved.
fn from_arguments(mut arguments: impl Iterator<Item = String>) -> Result<Option<String>, String> {
    let mut address = None;
    while let Some(argument) = arguments.next() {
        if argument != "--address" {
            return Err(format!("unknown argument `{argument}`"));
        }
        let given = arguments
            .next()
            .ok_or_else(|| "`--address` needs a value".to_owned())?;
        Server::at(&given).map_err(|_| format!("`{given}` is no address with https"))?;
        address = Some(given);
    }
    Ok(address)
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
        .on_menu_event(|app, event| menu::chosen(app, event.id().as_ref()))
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                menu::hide_window(window);
            }
        });
    app.invoke_handler(tauri::generate_handler![
        known,
        sign_in,
        sign_out,
        change_password,
        read,
        change,
        automate,
        start,
        decide,
        check,
        apply,
        address,
        draft,
        add_connector,
        replace_token,
        remove_connector,
        newer,
        download,
        notices,
        mute,
        permit,
        opened
    ])
    .manage(Newer::default())
    .setup(move |app| {
        let directory = app.path().app_config_dir()?;
        // Without the keychain, a person signs in again.
        let server = match given {
            Some(_) => None,
            None => saved::load(&directory, ADDRESS).ok().flatten(),
        };
        app.manage(Notices::new(given.is_none().then(|| directory.clone())));
        app.manage(Connection {
            server: Mutex::new(server.map(Arc::new)),
            saves: given.is_none(),
            address: given.unwrap_or_else(|| ADDRESS.to_owned()),
            directory,
        });
        #[cfg(target_os = "macos")]
        menu::icon(app.handle())?;
        notice::watch(app.handle());
        Ok(())
    })
    .build(tauri::generate_context!())
    .expect("the window could not be opened")
    .run(|_app, _event| {
        // A click on the icon in the Dock.
        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Reopen { .. } = _event {
            menu::open_window(_app);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_takes_an_address() {
        let read =
            |arguments: &[&str]| from_arguments(arguments.iter().map(|one| (*one).to_owned()));
        assert_eq!(read(&[]), Ok(None));
        let address = "http://127.0.0.1:1";
        assert_eq!(read(&["--address", address]), Ok(Some(address.to_owned())));
        for arguments in [
            &["--address"][..],
            &["--address", "http://pasu.example"],
            &["--token-file", "/none"],
            &["-psn_0_1"],
        ] {
            assert!(read(arguments).is_err(), "{arguments:?}");
        }
    }
}
