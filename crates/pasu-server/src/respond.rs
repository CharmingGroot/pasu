//! Carries out the steps of running playbooks that connectors do.
//!
//! A step is marked as sent before it is sent. If the server stops in between,
//! nobody knows whether it was carried out, so it is not sent again without a
//! person.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::Client;
use serde_json::json;
use tokio::sync::{watch, Notify};
use tokio::task::JoinSet;

use crate::bus::lock;
use crate::event::Millis;
use crate::health::{Health, Work};
use crate::log;
use crate::retry::Lines;
use crate::run::Order;
use crate::setup::Current;
use crate::store::{Error, Store};
use crate::webhook::{self, Answer, Reason};

const TICK: Duration = Duration::from_secs(1);
const SAVE_ATTEMPTS: usize = 30;

pub struct Responder {
    pub store: Arc<Mutex<Store>>,
    pub current: Arc<Current>,
    pub client: Client,
    pub health: Arc<Health>,
    pub lines: Arc<Lines>,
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

    /// The steps to send now, after the runs went on that can. `None` when
    /// the database does not answer.
    pub async fn take(&self, now: Millis) -> Option<Vec<Order>> {
        let (current, lines) = (Arc::clone(&self.current), Arc::clone(&self.lines));
        let orders = self
            .stored(move |store| {
                let setup = current.get();
                store.settle_runs(now)?;
                let started = store.start_automatic(&setup.playbooks, now)?;
                if started > 0 {
                    log::info("started without a person", json!({"runs": started}));
                }
                let mut waited_for = BTreeSet::new();
                let orders = store.take_steps(now, |connector| {
                    waited_for.insert(connector.to_owned());
                    let source = setup.sources.get(connector);
                    let actions = source.and_then(|source| source.actions.as_ref());
                    lines.turn(connector, actions.map_or(0, |one| one.retry_for), now)
                })?;
                lines.release(&waited_for);
                Ok(orders)
            })
            .await?;
        for order in &orders {
            self.lines.sent(order.connector());
        }
        Some(orders)
    }

    /// Sends one step and stores what became of it.
    async fn carry_out(self: Arc<Self>, order: Order) {
        let answer = self.send(&order, log::now()).await;
        self.finish(&order, answer, log::now()).await;
    }

    /// Stores what became of a step.
    pub async fn finish(&self, order: &Order, answer: Answer, now: Millis) {
        log::info(
            "step sent",
            json!({"incident": order.incident, "run": order.run, "step": order.step,
                "action": order.action, "answer": format!("{answer:?}")}),
        );
        for _ in 0..SAVE_ATTEMPTS {
            let (run, step) = (order.run, order.step);
            let saved = self
                .stored(move |store| store.finish_step(run, step, answer, now))
                .await;
            if saved.is_some() {
                break;
            }
            tokio::time::sleep(TICK).await;
        }
        // Until here, the step counts as one that the connector has.
        self.lines.answered(order.connector(), answer, now);
    }

    pub async fn send(&self, order: &Order, now: Millis) -> Answer {
        let setup = self.current.get();
        let endpoint = order.action.split_once('.').and_then(|(name, action)| {
            let source = setup.sources.get(name)?;
            source.connector.actions().get(action)?;
            Some(&source.actions.as_ref()?.endpoint)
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
        webhook::send(&self.client, endpoint, &order.id, body.to_string(), now).await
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
        let orders = responder.take(log::now()).await;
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
