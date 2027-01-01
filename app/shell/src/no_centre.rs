//! Where no notifications are shown yet.

use tauri::AppHandle;

use crate::notice::{Notice, Permission};
use crate::server::Problem;

pub fn start(_: &AppHandle) -> bool {
    false
}

pub fn permission() -> Permission {
    Permission::None
}

pub fn ask() {}

pub fn permit() -> Result<(), Problem> {
    Err(Problem::Failed)
}

pub fn show(_: &Notice) {}

pub fn remove(_: &str) {}
