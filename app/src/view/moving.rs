//! Redraws the main screen while something on it moves.

use leptos::ev;
use leptos::prelude::*;

use crate::layout::{columns, Columns, Frame, Layout, Region};
use crate::motion::{self, Moment};

/// The system asks for less motion.
pub fn calm() -> bool {
    let asked = window().match_media("(prefers-reduced-motion: reduce)");
    asked.ok().flatten().is_some_and(|asked| asked.matches())
}

fn now() -> f64 {
    window().performance().map_or(0.0, |clock| clock.now())
}

/// Calls `step` for each picture until it returns `false`. A window that is not
/// visible gets no pictures, so nothing is drawn for it.
fn each_frame(step: impl FnMut() -> bool + 'static) {
    let mut step = step;
    request_animation_frame(move || {
        if step() {
            each_frame(step);
        }
    });
}

/// A layout that changes gradually when new numbers come.
#[derive(Clone, Copy)]
pub struct Moving {
    pub moment: RwSignal<Moment>,
    pub layout: Memo<Layout>,
}

impl Moving {
    /// `still` turns motion off, for instance while the lines are not visible.
    pub fn new(target: Memo<Layout>, frame: RwSignal<Frame>, still: Signal<bool>) -> Self {
        let first = target.get_untracked();
        let ends = RwSignal::new((first.clone(), first));
        let moment = RwSignal::new(Moment::REST);
        let start = StoredValue::new(0.0);
        let running = StoredValue::new(false);
        let layout = Memo::new(move |_| {
            let done = moment.get().counted();
            ends.with(|(from, to)| Layout::mix(from, to, done))
        });
        Effect::new(move |before: Option<Frame>| {
            let frame = frame.get();
            let to = target.get();
            // Another size of the window or another part of a list is not news.
            // Neither is the first answer.
            let news = before == Some(frame) && layout.with_untracked(|now| !now.left.is_empty());
            if !news || still.get_untracked() || calm() {
                ends.set((to.clone(), to));
                moment.set(Moment::REST);
                return frame;
            }
            let from = layout.get_untracked();
            if from == to {
                return frame;
            }
            let arrived = to.rows.values().any(|row| row.grew);
            ends.set((from, to));
            start.set_value(now());
            moment.set(Moment::new(0.0, arrived));
            if !running.get_value() {
                running.set_value(true);
                each_frame(move || {
                    // Nothing is left when the screen was closed.
                    let Some(start) = start.try_get_value() else {
                        return false;
                    };
                    let arrived = moment.get_untracked().arrived;
                    let next = match moment.get_untracked().at {
                        Some(_) => Moment::new(now() - start, arrived),
                        None => Moment::REST,
                    };
                    moment.set(next);
                    running.set_value(next.at.is_some());
                    next.at.is_some()
                });
            }
            frame
        });
        Self { moment, layout }
    }
}

#[derive(Clone, Copy, PartialEq)]
struct Turn {
    from: Columns,
    before: Option<Region>,
    to: Option<Region>,
    k: f64,
}

/// The columns of the main screen, which move when a region opens.
#[derive(Clone, Copy)]
pub struct Spread {
    pub columns: Memo<Columns>,
    turn: RwSignal<Turn>,
}

impl Spread {
    pub fn new(frame: RwSignal<Frame>, open: Signal<Option<Region>>) -> Self {
        let turn = RwSignal::new(Turn {
            from: columns(frame.get_untracked().width, None),
            before: None,
            to: None,
            k: 1.0,
        });
        let now_at = Memo::new(move |_| {
            let to = |turn: Turn| columns(frame.get().width, turn.to);
            match turn.get() {
                turn if turn.k >= 1.0 => to(turn),
                turn => turn.from.mix(to(turn), motion::ease(turn.k)),
            }
        });
        let running = StoredValue::new(false);
        let start = StoredValue::new(0.0);
        Effect::new(move |_| {
            let to = open.get();
            let last = turn.get_untracked();
            if last.to == to {
                return;
            }
            let still = calm();
            turn.set(Turn {
                from: now_at.get_untracked(),
                before: last.to,
                to,
                k: if still { 1.0 } else { 0.0 },
            });
            start.set_value(now());
            if still || running.get_value() {
                return;
            }
            running.set_value(true);
            each_frame(move || {
                // Nothing is left when the screen was closed.
                let Some(start) = start.try_get_value() else {
                    return false;
                };
                let k = ((now() - start) / motion::SPREAD).min(1.0);
                turn.update(|turn| turn.k = k);
                running.set_value(k < 1.0);
                k < 1.0
            });
        });
        Self {
            columns: now_at,
            turn,
        }
    }

    /// The region that is open, or opens or closes.
    pub fn region(self) -> Option<Region> {
        let turn = self.turn.get();
        turn.to.or(turn.before.filter(|_| turn.k < 1.0))
    }

    /// How far a region is open, from 0 to 1.
    pub fn of(self, region: Region) -> f64 {
        let turn = self.turn.get();
        let k = motion::ease(turn.k);
        if turn.to == Some(region) {
            k
        } else if turn.before == Some(region) {
            1.0 - k
        } else {
            0.0
        }
    }
}

/// A number that counts to its new value.
pub fn rolling(value: Signal<i64>) -> Signal<i64> {
    let shown = RwSignal::new(value.get_untracked());
    let turn = StoredValue::new(0_u32);
    Effect::new(move |before: Option<i64>| {
        let to = value.get();
        let from = shown.get_untracked();
        turn.update_value(|turn| *turn = turn.wrapping_add(1));
        if before.is_none() || from == to || calm() {
            shown.set(to);
            return to;
        }
        let (mine, start) = (turn.get_value(), now());
        each_frame(move || {
            if turn.try_get_value() != Some(mine) {
                return false;
            }
            let k = ((now() - start) / motion::COUNT).min(1.0);
            shown.set(motion::mix(from as f64, to as f64, motion::ease(k)).round() as i64);
            k < 1.0
        });
        to
    });
    shown.into()
}

/// Runs `act` when the pointer or the attention leaves the window. A row does
/// not hear of the pointer that went to another window.
pub fn on_leave(act: impl Fn() + Clone + 'static) {
    let also = act.clone();
    let left = window_event_listener(ev::blur, move |_| act());
    let out = window_event_listener(ev::pointerout, move |event| {
        if event.related_target().is_none() {
            also();
        }
    });
    on_cleanup(move || {
        left.remove();
        out.remove();
    });
}
