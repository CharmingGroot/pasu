//! What the menu bar and the arrow keys do. Buttons take Enter and Tab as they
//! are, and a page closes what is open with Escape itself.

use leptos::ev;
use leptos::prelude::*;
use wasm_bindgen::JsCast;

use super::{Page, Shared};
use crate::api::Period;

/// The rows of a list that can be opened.
const ROWS: &str = ".tw button.tr, #assets aside button";

pub fn listen(shared: Shared) {
    let chosen = window_event_listener_untyped("menu", move |event| {
        let event = event.dyn_into::<web_sys::CustomEvent>().ok();
        let word = event.and_then(|event| event.detail().as_string());
        match word.as_deref() {
            Some("status") => shared.show(Page::Status),
            Some("incidents") => shared.show(Page::Incidents),
            Some("assets") => shared.show(Page::Assets),
            Some("events") => shared.show(Page::Events),
            Some("hour") => shared.period.set(Period::Hour),
            Some("day") => shared.period.set(Period::Day),
            Some("week") => shared.period.set(Period::Week),
            Some("refresh") => shared.refresh(),
            Some("back") => escape(),
            Some("find") => find(),
            _ => {}
        }
    });
    let pressed = window_event_listener(ev::keydown, move |event| {
        let down = match event.key().as_str() {
            "ArrowDown" => true,
            "ArrowUp" => false,
            _ => return,
        };
        let held = event.meta_key() || event.alt_key() || event.ctrl_key() || event.shift_key();
        if !held && go(down) {
            event.prevent_default();
        }
    });
    on_cleanup(move || {
        chosen.remove();
        pressed.remove();
    });
}

/// Moves the focus to the next row, and from outside the list to the first.
fn go(down: bool) -> bool {
    let Ok(rows) = document().query_selector_all(ROWS) else {
        return false;
    };
    let focused = document().active_element();
    let at = (0..rows.length()).find(|at: &u32| {
        let row = rows.get(*at).and_then(|row| row.dyn_into().ok());
        row.is_some() && row == focused
    });
    let next: u32 = match at {
        Some(at) if down => at + 1,
        Some(at) => at.saturating_sub(1),
        None => 0,
    };
    let row = rows.get(next).and_then(|row| row.dyn_into().ok());
    if let Some(row) = row {
        let row: web_sys::HtmlElement = row;
        let _ = row.focus();
    }
    rows.length() > 0
}

/// Goes to the field for words, on a page that has one.
fn find() {
    let field = document().query_selector(".find input").ok().flatten();
    if let Some(field) = field.and_then(|field| field.dyn_into::<web_sys::HtmlInputElement>().ok())
    {
        let _ = field.focus();
        field.select();
    }
}

fn escape() {
    let init = web_sys::KeyboardEventInit::new();
    init.set_key("Escape");
    if let Ok(event) = web_sys::KeyboardEvent::new_with_keyboard_event_init_dict("keydown", &init) {
        let _ = window().dispatch_event(&event);
    }
}
