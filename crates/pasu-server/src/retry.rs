//! When a connector is asked again that did not take a step.
//!
//! Each step has its own pauses. A connector that takes nothing is held: no
//! step goes there, but for one from time to time that shows whether it is
//! back. What is known here is lost when the server stops, and a few steps
//! find it out again.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use serde::Serialize;
use serde_json::json;

use crate::event::Millis;
use crate::health::open;
use crate::log;
use crate::webhook::{Answer, Reason};

const SECOND: Millis = 1000;
/// The pause after the first attempt of a step. Each one is twice as long.
const FIRST: Millis = 2 * SECOND;
const LONGEST: Millis = 60 * SECOND;
/// How long a connector can ask to wait. A wrong time must not end its work.
const MAX_ASKED: Millis = 10 * 60 * SECOND;
/// Steps at one connector at the same time. They do not count for the others.
const MAX_SENDING: usize = 4;
/// Answers in a row that hold a connector.
const FAILURES: u32 = 3;
/// The pause before the first look whether a held connector is back.
const FIRST_LOOK: Millis = 10 * SECOND;

fn random(below: Millis) -> Millis {
    let random = getrandom::u64().unwrap_or(0) % below.max(1).unsigned_abs();
    random.try_into().unwrap_or(0)
}

/// When a step is sent again after `attempts`, or `None` when it has failed.
/// The times differ, so that steps that failed together do not come back
/// together. The last attempt is at `give_up_at`.
#[must_use]
pub fn again(
    attempts: u32,
    asked: Option<Millis>,
    now: Millis,
    give_up_at: Millis,
) -> Option<Millis> {
    if now >= give_up_at {
        return None;
    }
    let doubled = 2_i64.saturating_pow(attempts.saturating_sub(1));
    let pause = FIRST.saturating_mul(doubled).min(LONGEST);
    let at_least = asked.map_or(pause / 2, |asked| asked.min(MAX_ASKED));
    let due = now.saturating_add(at_least + random(pause));
    Some(due.min(give_up_at))
}

/// A connector that no step is sent to for now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Hold {
    pub since: Millis,
    #[serde(serialize_with = "text")]
    pub reason: Reason,
    /// When one step goes there, to see whether it is back.
    pub next_at: Millis,
    #[serde(skip)]
    pause: Millis,
}

fn text<S: serde::Serializer>(reason: &Reason, to: S) -> Result<S::Ok, S::Error> {
    to.collect_str(reason)
}

impl Hold {
    /// Why a step was not carried out that waited for the connector.
    #[must_use]
    pub fn unsent(&self) -> Reason {
        match self.reason {
            Reason::Unreachable | Reason::Status(429 | 503) => self.reason,
            // These say that a request was sent, which is not so for the step.
            _ => Reason::NotSent,
        }
    }
}

/// What can be sent to one connector now.
#[derive(Clone, Copy, Debug)]
pub struct Turn {
    /// How many steps.
    pub room: usize,
    pub hold: Option<Hold>,
    /// How long a step is sent again before it has failed.
    pub retry_for: Millis,
}

#[derive(Default)]
struct Line {
    sending: usize,
    /// In a row.
    failures: u32,
    hold: Option<Hold>,
}

/// What is known about the connectors, by name.
#[derive(Default)]
pub struct Lines(Mutex<BTreeMap<String, Line>>);

impl Lines {
    #[must_use]
    pub fn hold(&self, connector: &str) -> Option<Hold> {
        open(&self.0).get(connector).and_then(|line| line.hold)
    }

    #[must_use]
    pub fn turn(&self, connector: &str, retry_for: Millis, now: Millis) -> Turn {
        let lines = open(&self.0);
        let (sending, hold) = lines
            .get(connector)
            .map_or((0, None), |line| (line.sending, line.hold));
        let room = match hold {
            Some(hold) => usize::from(sending == 0 && now >= hold.next_at),
            None => MAX_SENDING.saturating_sub(sending),
        };
        Turn {
            room,
            hold,
            retry_for,
        }
    }

    /// Ends the hold of each connector that no step waits for: none would show
    /// that it is back. The next failure holds it again at once.
    pub fn release(&self, waited_for: &BTreeSet<String>) {
        for (connector, line) in open(&self.0).iter_mut() {
            if line.sending == 0 && !waited_for.contains(connector) && line.hold.take().is_some() {
                let about = json!({"connector": connector});
                log::info("no step waits for the connector", about);
            }
        }
    }

    pub fn sent(&self, connector: &str) {
        let mut lines = open(&self.0);
        lines.entry(connector.to_owned()).or_default().sending += 1;
    }

    pub fn answered(&self, connector: &str, answer: Answer, now: Millis) {
        let mut lines = open(&self.0);
        let line = lines.entry(connector.to_owned()).or_default();
        line.sending = line.sending.saturating_sub(1);
        let (reason, asked) = match answer {
            Answer::Later(reason, asked) => (reason, asked),
            Answer::Unknown(reason) => (reason, None),
            // Nobody was asked.
            Answer::Refused(Reason::NoAddress) => return,
            Answer::Done | Answer::Refused(_) => {
                line.failures = 0;
                if let Some(hold) = line.hold.take() {
                    let seconds = (now - hold.since) / SECOND;
                    log::info(
                        "connector is back",
                        json!({"connector": connector, "after_seconds": seconds}),
                    );
                }
                return;
            }
        };
        line.failures = line.failures.saturating_add(1);
        let asked = asked.map(|asked| asked.clamp(SECOND, MAX_ASKED));
        let pause = match line.hold {
            // Sent before the connector was held.
            Some(hold) if now < hold.next_at => {
                let next_at = now + asked.unwrap_or(0);
                line.hold = Some(Hold {
                    next_at: next_at.max(hold.next_at),
                    ..hold
                });
                return;
            }
            Some(hold) => (hold.pause * 2).min(LONGEST),
            None if line.failures < FAILURES && asked.is_none() => return,
            None => {
                log::info(
                    "connector is held",
                    json!({"connector": connector, "reason": reason.to_string()}),
                );
                FIRST_LOOK
            }
        };
        line.hold = Some(Hold {
            since: line.hold.map_or(now, |hold| hold.since),
            reason,
            next_at: now + asked.unwrap_or(pause),
            pause,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AWAY: Answer = Answer::Later(Reason::Unreachable, None);

    fn fail(lines: &Lines, answer: Answer, now: Millis) {
        lines.sent("c");
        lines.answered("c", answer, now);
    }

    fn room(lines: &Lines, now: Millis) -> usize {
        lines.turn("c", 0, now).room
    }

    #[test]
    fn the_pauses_of_a_step_grow_up_to_the_end() {
        let end = 900 * SECOND;
        for (attempts, from, to) in [(1, 1, 3), (2, 2, 6), (5, 16, 48), (9, 30, 90), (99, 30, 90)] {
            for _ in 0..50 {
                let due = again(attempts, None, 0, end).unwrap();
                assert!((from * SECOND..to * SECOND).contains(&due), "{due}");
            }
        }
        assert_eq!(again(9, None, end - 1, end), Some(end));
        assert_eq!(again(1, None, end, end), None);
    }

    #[test]
    fn a_step_is_not_sent_before_the_connector_asked_for_it() {
        for _ in 0..50 {
            let due = again(1, Some(30 * SECOND), 0, i64::MAX).unwrap();
            assert!((30 * SECOND..32 * SECOND).contains(&due), "{due}");
        }
        let day = Some(24 * 3600 * SECOND);
        assert!(again(1, day, 0, i64::MAX).unwrap() < MAX_ASKED + FIRST);
    }

    #[test]
    fn a_connector_that_takes_nothing_is_held_until_one_step_arrives() {
        let lines = Lines::default();
        assert_eq!(room(&lines, 0), MAX_SENDING);
        fail(&lines, AWAY, 0);
        fail(&lines, AWAY, 0);
        assert_eq!(room(&lines, 0), MAX_SENDING);
        fail(&lines, AWAY, 0);
        assert_eq!(room(&lines, FIRST_LOOK - 1), 0);
        assert_eq!(room(&lines, FIRST_LOOK), 1);
        // One at a time, and the next look is later.
        lines.sent("c");
        assert_eq!(room(&lines, FIRST_LOOK), 0);
        lines.answered("c", AWAY, FIRST_LOOK);
        let hold = lines.hold("c").unwrap();
        assert_eq!((hold.since, hold.next_at), (0, 3 * FIRST_LOOK));
        fail(&lines, Answer::Done, 3 * FIRST_LOOK);
        assert_eq!(room(&lines, 3 * FIRST_LOOK), MAX_SENDING);
        assert_eq!(lines.hold("c"), None);
        // No other connector was held.
        assert_eq!(lines.turn("d", 0, 0).room, MAX_SENDING);
    }

    #[test]
    fn a_connector_that_answers_is_there() {
        let lines = Lines::default();
        for _ in 0..9 {
            fail(&lines, AWAY, 0);
            fail(&lines, Answer::Refused(Reason::Status(400)), 0);
            fail(&lines, AWAY, 0);
            fail(&lines, Answer::Done, 0);
        }
        assert_eq!(lines.hold("c"), None);
    }

    #[test]
    fn a_connector_that_asks_to_wait_is_held_at_once() {
        let lines = Lines::default();
        let busy = Answer::Later(Reason::Status(503), Some(120 * SECOND));
        lines.sent("c");
        fail(&lines, busy, 0);
        assert_eq!(lines.hold("c").unwrap().next_at, 120 * SECOND);
        // One that was under way has nothing to say about later.
        lines.answered("c", AWAY, SECOND);
        assert_eq!(lines.hold("c").unwrap().next_at, 120 * SECOND);
        fail(&lines, busy, 120 * SECOND);
        assert_eq!(lines.hold("c").unwrap().next_at, 240 * SECOND);
    }

    #[test]
    fn a_connector_that_no_step_waits_for_is_not_held() {
        let lines = Lines::default();
        for _ in 0..FAILURES {
            fail(&lines, AWAY, 0);
        }
        let waiting = BTreeSet::from(["c".to_owned()]);
        lines.release(&waiting);
        assert!(lines.hold("c").is_some());
        // The one on its way can still show it.
        lines.sent("c");
        lines.release(&BTreeSet::new());
        assert!(lines.hold("c").is_some());
        lines.answered("c", AWAY, FIRST_LOOK);
        lines.release(&BTreeSet::new());
        assert_eq!(lines.hold("c"), None);
        fail(&lines, AWAY, LONGEST);
        assert!(lines.hold("c").is_some());
    }

    #[test]
    fn a_step_that_waited_was_not_sent() {
        let hold = |reason| Hold {
            since: 0,
            reason,
            next_at: 0,
            pause: 0,
        };
        for (reason, expected) in [
            (Reason::Unreachable, "unreachable"),
            (Reason::Status(503), "status_503"),
            (Reason::NoAnswer, "not_sent"),
            (Reason::Status(504), "not_sent"),
        ] {
            assert_eq!(hold(reason).unsent().to_string(), expected);
        }
    }
}
