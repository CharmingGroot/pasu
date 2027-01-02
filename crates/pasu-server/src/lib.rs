//! Receives events over connectors, normalizes them and correlates them.
//!
//! `ingest` stores a raw record and hands it to `bus`. `normalize` and
//! `correlate` read from there and never call each other. Only `normalize` uses
//! moldette and only `detect` uses chainette: neither type leaves its module.

pub mod account;
pub mod alert;
pub mod api;
pub mod asset;
pub mod backup;
pub mod bus;
pub mod change;
pub mod config;
pub mod correlate;
pub mod detect;
pub mod event;
pub mod health;
pub mod incident;
pub mod ingest;
pub mod log;
pub mod metrics;
pub mod names;
pub mod normalize;
pub mod otlp;
pub mod overview;
pub mod playbook;
pub mod respond;
pub mod retain;
pub mod retry;
pub mod run;
pub mod search;
pub mod setup;
pub mod shipped;
pub mod stamp;
pub mod store;
pub mod token;
pub mod webhook;
pub mod worker;
