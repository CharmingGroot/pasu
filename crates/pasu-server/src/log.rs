//! One JSON object per line on standard error. Callers pass no content of
//! events and no secrets.

use std::io::Write;

use serde_json::{json, Value};

use crate::event::Millis;

pub fn info(message: &str, fields: Value) {
    write("info", message, fields);
}

pub fn error(message: &str, fields: Value) {
    write("error", message, fields);
}

fn write(level: &str, message: &str, fields: Value) {
    let line = json!({"at": now(), "level": level, "message": message, "fields": fields});
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}

#[must_use]
pub fn now() -> Millis {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| Millis::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}
