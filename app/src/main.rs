//! The screens of the desktop app.

mod api;
mod data;
mod graph;
mod layout;
mod map;
mod motion;
mod names;
mod text;
mod view;

fn main() {
    leptos::mount::mount_to_body(view::App);
}
