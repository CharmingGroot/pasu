//! Receives events over connectors, normalizes them and correlates them.
//!
//! `ingest` stores a raw record and hands it to `bus`. `normalize` and
//! `detect` read from there and never call each other. Only `normalize` uses
//! moldette and only `detect` uses chainette: neither type leaves its module.

pub mod detect;
pub mod event;
pub mod normalize;
