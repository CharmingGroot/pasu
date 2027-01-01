//! Carries out the steps of running playbooks that connectors do.
//!
//! A step is marked as sent before it is sent. If the server stops in between,
//! nobody knows whether it was carried out, so it is not sent again without a
//! person.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::Client;
use serde_json::json;
use tokio::sync::{watch, Notify};
use tokio::task::JoinSet;

use crate::bus::lock;
use crate::health::{Health, Work};
use crate::log;
use crate::run::Order;
use crate::setup::Current;
use crate::store::{Error, Store};
use crate::webhook::{self, Answer, Reason};

const TICK: Duration = Duration::from_secs(1);
/// Steps sent at the same time, so that a slow connector does not hold back
/// the others.
const MAX_SENDING: usize = 8;
const SAVE_ATTEMPTS: usize = 30;

pub struct Responder {
    pub store: Arc<Mutex<Store>>,
    pub current: Arc<Current>,
    pub client: Client,
    pub health: Arc<Health>,
}

impl Responder {
    async fn stored<T, F>(&self, work: F) -> Option<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Store) -> Result<T, Error> + Send + 'static,
    {
        let store = Arc::clone(&self.store);
        let done = tokio::task::spawn_blocking(move || work(&mut lock(&store))).await;
        let error = match done {
            Ok(Ok(value)) => return Some(value),
            Ok(Err(error)) => error.to_string(),
            Err(_) => "the step panicked".to_owned(),
        };
        log::error("playbooks wait", json!({"error": error}));
        self.health.failed(Work::Playbooks, error);
        None
    }

    /// Sends one step and stores what became of it.
    async fn carry_out(self: Arc<Self>, order: Order) {
        let answer = self.send(&order).await;
        log::info(
            "step sent",
            json!({"incident": order.incident, "run": order.run, "step": order.step,
                "action": order.action, "answer": format!("{answer:?}")}),
        );
        for _ in 0..SAVE_ATTEMPTS {
            let (run, step) = (order.run, order.step);
            let saved = self
                .stored(move |store| store.finish_step(run, step, answer, log::now()))
                .await;
            if saved.is_some() {
                return;
            }
            tokio::time::sleep(TICK).await;
        }
    }

    async fn send(&self, order: &Order) -> Answer {
        let setup = self.current.get();
        let endpoint = order.action.split_once('.').and_then(|(name, action)| {
            let source = setup.sources.get(name)?;
            source.connector.actions().get(action)?;
            source.actions.as_ref()
        });
        let Some(endpoint) = endpoint else {
            return Answer::Refused(Reason::NoAddress);
        };
        let mut body = json!({
            "type": order.action,
            "data": {
                "incident": order.incident,
                "run": order.run,
                "step": order.step,
                "target": order.target,
                "values": order.values,
            },
        });
        if let Some(undone) = &order.undoes {
            body["data"]["undoes"] = json!(undone);
        }
        webhook::send(
            &self.client,
            endpoint,
            &order.id,
            body.to_string(),
            log::now(),
        )
        .await
    }
}

/// Runs until `stop` changes. `wake` is notified when a person changed a run.
pub async fn run(responder: Arc<Responder>, wake: Arc<Notify>, mut stop: watch::Receiver<bool>) {
    let mut sending = JoinSet::new();
    while !*stop.borrow() {
        let found = responder
            .stored(|store| store.interrupt_steps(log::now()))
            .await;
        if found.is_some() {
            break;
        }
        tokio::time::sleep(TICK).await;
    }
    while !*stop.borrow() {
        responder.health.begin(Work::Playbooks);
        let free = MAX_SENDING - sending.len();
        let current = Arc::clone(&responder.current);
        let orders = responder
            .stored(move |store| {
                store.settle_runs(log::now())?;
                let started = store.start_automatic(&current.get().playbooks, log::now())?;
                if started > 0 {
                    log::info("started without a person", json!({"runs": started}));
                }
                store.take_steps(free, log::now())
            })
            .await;
        if orders.is_some() {
            responder.health.done(Work::Playbooks, TICK);
        }
        for order in orders.unwrap_or_default() {
            sending.spawn(Arc::clone(&responder).carry_out(order));
        }
        tokio::select! {
            () = tokio::time::sleep(TICK) => {}
            () = wake.notified() => {}
            Some(_) = sending.join_next() => {}
            _ = stop.changed() => {}
        }
    }
    // The answers to what was sent are still worth knowing.
    while sending.join_next().await.is_some() {}
}
