//! The screens of the desktop app.

mod api;
mod data;
mod graph;
mod groups;
mod layout;
mod map;
mod motion;
mod names;
mod progress;
mod rows;
mod text;
mod view;
mod web;
mod yaml;

fn main() {
    leptos::mount::mount_to_body(view::App);
}
