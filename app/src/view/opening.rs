//! From signing in to the first screen: a line runs around the sign of the
//! project until the numbers are there, then the sign goes to its place in the
//! menu.

use std::time::Duration;

use leptos::html;
use leptos::prelude::*;

use super::moving::calm;
use super::parts::Mark;
use super::Shared;

/// Where the sign was when the form left, or `None` for the middle.
pub type Place = Option<(f64, f64)>;

/// A shorter wait would only flicker.
const SHORTEST: Duration = Duration::from_millis(450);
/// The line closes. The styles have the same times.
const CLOSING: Duration = Duration::from_millis(220);
const GOING: Duration = Duration::from_millis(460);
/// Around the sign, from the middle of its upper side.
const AROUND: &str =
    "M32-6H52A18 18 0 0 1 70 12V52A18 18 0 0 1 52 70H12A18 18 0 0 1-6 52V12A18 18 0 0 1 12-6Z";

pub fn place_of(selector: &str) -> Place {
    let sign = document().query_selector(selector).ok().flatten()?;
    let area = sign.get_bounding_client_rect();
    Some((area.left(), area.top()))
}

#[component]
pub fn Opening(
    from: Place,
    /// Set when the first screen can be used.
    open: RwSignal<bool>,
) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let still = calm();
    let waited = RwSignal::new(still);
    if !still {
        set_timeout(
            move || {
                waited.try_set(true);
            },
            SHORTEST,
        );
    }
    // A screen without numbers says why there are none.
    let ready = Memo::new(move |_| {
        waited.get()
            && (shared.overview.with(Option::is_some) || shared.problem.with(Option::is_some))
    });
    let going = RwSignal::new(None::<String>);
    let sign = NodeRef::<html::Div>::new();
    let go = move || {
        // Signed out meanwhile.
        let Some(Some(sign)) = sign.try_get_untracked() else {
            return;
        };
        let (now, to) = (
            sign.get_bounding_client_rect(),
            document().query_selector("#rail .mark").ok().flatten(),
        );
        let to = to.map(|to| to.get_bounding_client_rect());
        going.set(Some(to.map_or(String::new(), |to| {
            let (x, y) = (to.left() - now.left(), to.top() - now.top());
            format!(
                "translate({x}px, {y}px) scale({})",
                to.width() / now.width()
            )
        })));
        set_timeout(
            move || {
                if going.try_get_untracked().is_some() {
                    open.set(true);
                }
            },
            GOING,
        );
    };
    Effect::new(move |_| {
        if !ready.get() {
        } else if still {
            open.set(true);
        } else {
            set_timeout(go, CLOSING);
        }
    });
    let at = from.map(|(left, top)| format!("left: {left}px; top: {top}px"));
    view! {
        <div class="opening" class:go=move || going.with(Option::is_some) role="status" aria-label="불러오는 중">
            <div class="sign" style=at node_ref=sign style:transform=going>
                <Mark size=52/>
                <svg class="lap" class:full=ready viewBox="0 0 64 64" aria-hidden="true"><path d=AROUND pathLength="1"/></svg>
            </div>
        </div>
    }
}
