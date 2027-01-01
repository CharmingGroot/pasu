//! The frame of all screens: the menu, the connection and shared parts.

mod account;
mod adding;
mod applying;
mod assets;
mod course;
mod editor;
mod events;
mod flows;
mod handling;
mod incidents;
mod keys;
mod making;
mod moving;
mod notices;
mod opening;
mod parts;
mod review;
mod search;
mod setup;
mod status;

use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::api::{self, Known, Labels, Overview, Period, Problem, Resource, State};
use crate::data::Model;
use crate::names;
use crate::web::Node;
use applying::Checked;
use opening::{Opening, Place};
use parts::Icon;
use search::{Choice, Sought};
use setup::Settings;

const EVERY: Duration = Duration::from_secs(5);
const THEME: &str = "theme";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Status,
    Incidents,
    Assets,
    Events,
    Setup,
}

/// Stays while one of its incidents is looked at.
#[derive(Clone, PartialEq)]
pub struct OpenGroup {
    pub state: State,
    pub rule: String,
    /// How many incidents are asked for.
    pub limit: u32,
}

/// What all screens read.
#[derive(Clone, Copy)]
pub struct Shared {
    pub page: RwSignal<Page>,
    pub period: RwSignal<Period>,
    /// How new the last event of an open incident must be, if that was chosen.
    pub active: RwSignal<Option<Period>>,
    pub overview: RwSignal<Option<Overview>>,
    pub model: RwSignal<Model>,
    pub names: Memo<Labels>,
    /// Counts up when it is time to ask the server again.
    pub tick: RwSignal<u32>,
    pub live: RwSignal<bool>,
    pub problem: RwSignal<Option<Problem>>,
    /// Text next to the pointer.
    pub tip: RwSignal<Option<(f64, f64, String)>>,
    /// The filters of the event list. An empty kind is an event without one.
    pub connector: RwSignal<Option<String>>,
    pub kind: RwSignal<Option<String>>,
    /// What the lists are searched for.
    pub in_events: Sought,
    pub in_incidents: Sought,
    pub in_assets: Sought,
    pub in_setup: Sought,
    pub settings: Settings,
    /// What the server said about a changed bundle.
    pub checked: RwSignal<Option<Checked>>,
    /// Whether the values to choose from are open. Escape closes them first.
    pub filtering: RwSignal<bool>,
    /// The state that the list of incidents shows.
    pub state: RwSignal<State>,
    /// The incident that is open.
    pub incident: RwSignal<Option<i64>>,
    /// The incident that was left, whose row the keys go on from.
    pub left: RwSignal<Option<i64>>,
    /// The group of incidents that is open.
    pub group: RwSignal<Option<OpenGroup>>,
    /// The asset that is open.
    pub asset: RwSignal<Option<i64>>,
}

impl Shared {
    fn new() -> Self {
        let overview = RwSignal::new(None::<Overview>);
        Self {
            page: RwSignal::new(Page::Status),
            period: RwSignal::new(search::USUAL),
            active: RwSignal::new(None),
            overview,
            names: Memo::new(move |_| {
                overview.with(|one| {
                    one.as_ref()
                        .map(|one| one.names.clone())
                        .unwrap_or_default()
                })
            }),
            model: RwSignal::new(Model::default()),
            tick: RwSignal::new(0),
            live: RwSignal::new(true),
            problem: RwSignal::new(None),
            tip: RwSignal::new(None),
            connector: RwSignal::new(None),
            kind: RwSignal::new(None),
            in_events: Sought::new(),
            in_incidents: Sought::new(),
            in_assets: Sought::new(),
            in_setup: Sought::new(),
            settings: Settings::new(),
            checked: RwSignal::new(None),
            filtering: RwSignal::new(false),
            state: RwSignal::new(State::Waiting),
            incident: RwSignal::new(None),
            left: RwSignal::new(None),
            group: RwSignal::new(None),
            asset: RwSignal::new(None),
        }
    }

    pub fn connector(self, id: &str) -> (String, &'static str) {
        self.names.with(|names| names.connector(id))
    }

    pub fn kind(self, id: &str) -> (String, &'static str) {
        self.names.with(|names| names.kind(id))
    }

    pub fn rule(self, id: &str) -> String {
        self.names.with(|names| names.rule(id))
    }

    pub fn playbook(self, id: &str) -> String {
        self.names.with(|names| names.playbook(id))
    }

    pub fn action(self, id: &str) -> (String, &'static str) {
        self.names.with(|names| names.action(id))
    }

    /// Whether the period is shorter than the usual one, which can be why a
    /// list is empty.
    pub fn hurried(self) -> bool {
        self.period.get() == Period::Hour
    }

    /// Back to the usual period, if that shows more.
    pub fn take_time(self) {
        if self.period.get_untracked() == Period::Hour {
            self.period.set(search::USUAL);
        }
    }

    /// Chooses the period of the list that is on the screen.
    pub fn choose(self, period: Period) {
        let incidents = self.page.get_untracked() == Page::Incidents;
        if incidents && self.state.get_untracked() != State::Resolved {
            self.active.set(Some(period));
        } else {
            self.period.set(period);
        }
    }

    pub fn refresh(self) {
        self.tick.update(|tick| *tick = tick.wrapping_add(1));
    }

    /// Opens a page as the menu does: without what was open on it.
    pub fn show(self, page: Page) {
        self.incident.set(None);
        self.asset.set(None);
        self.page.set(page);
    }

    pub fn show_events(self, connector: Option<String>, kind: Option<String>) {
        self.connector.set(connector);
        self.kind.set(kind);
        self.in_events.clear();
        self.page.set(Page::Events);
    }

    pub fn show_events_of(self, asset: Choice, kind: Option<String>) {
        self.show_events(None, kind);
        self.in_events.about(asset);
    }

    pub fn show_incidents(self, state: State) {
        self.in_incidents.clear();
        self.active.set(None);
        self.group.set(None);
        self.state.set(state);
        self.incident.set(None);
        self.page.set(Page::Incidents);
    }

    /// The open incidents of one asset.
    pub fn show_incidents_of(self, asset: Choice, state: State, group: Option<OpenGroup>) {
        self.show_incidents(state);
        self.in_incidents.about(asset);
        self.group.set(group);
    }

    /// Changes the list of the incident page to another state.
    pub fn show_state(self, state: State) {
        // Its button shows another period there, and would not say why the open
        // ones are so few.
        if state == State::Resolved {
            self.active.set(None);
        }
        self.state.set(state);
    }

    /// Opens the settings of a connector, a kind, a rule or a playbook.
    pub fn show_setup(self, node: Node) {
        self.in_setup.clear();
        self.settings.choose(node);
        self.page.set(Page::Setup);
    }

    pub fn show_incident(self, number: i64) {
        self.incident.set(Some(number));
        self.page.set(Page::Incidents);
    }
}

#[component]
pub fn App() -> impl IntoView {
    let shared = Shared::new();
    provide_context(shared);
    set_theme(stored_theme().as_deref() == Some("light"));
    // Nothing is shown until the window answered.
    let asked = RwSignal::new(false);
    let known = RwSignal::new(Known::default());
    spawn_local(async move {
        known.set(api::known().await.unwrap_or_default());
        asked.set(true);
    });
    Effect::new(move |_| {
        if matches!(
            shared.problem.get(),
            Some(Problem::NotConnected | Problem::Session)
        ) {
            known.update(|known| known.connected = false);
        }
    });
    set_interval(
        move || {
            if shared.live.get_untracked() {
                shared.refresh();
            }
        },
        EVERY,
    );
    // A window that was covered got no answers meanwhile.
    let seen = window_event_listener(ev::visibilitychange, move |_| {
        if !document().hidden() && shared.live.get_untracked() {
            shared.refresh();
        }
    });
    on_cleanup(move || seen.remove());
    let place = RwSignal::new(Place::None);
    let open = RwSignal::new(false);
    // A refused password leaves the form, and what was typed, as it is.
    let shown = Memo::new(move |_| asked.get().then(|| known.with(|known| known.connected)));
    view! {
        {move || match shown.get() {
            None => ().into_any(),
            Some(false) => view! { <account::SignIn known place/> }.into_any(),
            Some(true) => {
                open.set(false);
                let from = place.get_untracked();
                view! {
                    <Screens known open/>
                    <Show when=move || !open.get()><Opening from open/></Show>
                }
                .into_any()
            }
        }}
        <Show when=move || shared.tip.with(Option::is_some)>
            <div id="tip" style:left=move || shared.tip.with(|tip| tip.as_ref().map(|tip| format!("{}px", tip.0)))
                style:top=move || shared.tip.with(|tip| tip.as_ref().map(|tip| format!("{}px", tip.1)))>
                {move || shared.tip.with(|tip| tip.as_ref().map(|tip| tip.2.clone()))}
            </div>
        </Show>
    }
}

#[component]
fn Screens(known: RwSignal<Known>, open: RwSignal<bool>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    api::poll(
        move || {
            Some(Resource::Overview {
                period: shared.period.get(),
            })
        },
        move |now: Overview| {
            let model = shared.overview.with_untracked(|before| {
                // Another period has other numbers, but nothing grew.
                let same = before
                    .as_ref()
                    .filter(|before| before.bar_width == now.bar_width);
                Model::new(&now, same)
            });
            shared.model.set(model);
            shared.overview.set(Some(now));
        },
    );
    keys::listen(shared);
    notices::follow(shared);
    let menu = move |page: Page, name: &'static str, icon: &'static str| {
        view! {
            <button aria-current=move || (shared.page.get() == page).then_some("page")
                on:click=move |_| shared.show(page)>
                <Icon path=icon/>{name}
            </button>
        }
    };
    view! {
        <nav id="rail" class:wait=move || !open.get()>
            <parts::Mark size=30/>
            {menu(Page::Status, "현황", names::FLOW)}
            {menu(Page::Incidents, "인시던트", names::CASE)}
            {menu(Page::Assets, "자산", names::ASSETS)}
            {menu(Page::Events, "이벤트", names::LIST)}
            {menu(Page::Setup, "관리", names::SLIDERS)}
            <account::User known/>
        </nav>
        {move || match shared.page.get() {
            Page::Status => view! { <status::Status/> }.into_any(),
            Page::Incidents => view! { <incidents::Incidents/> }.into_any(),
            Page::Assets => view! { <assets::Assets/> }.into_any(),
            Page::Events => view! { <events::Events/> }.into_any(),
            Page::Setup => view! { <setup::Management/> }.into_any(),
        }}
    }
}

fn storage() -> Option<web_sys::Storage> {
    window().local_storage().ok().flatten()
}

fn stored_theme() -> Option<String> {
    storage()?.get_item(THEME).ok().flatten()
}

fn set_theme(light: bool) {
    let name = if light { "light" } else { "dark" };
    if let Some(root) = document().document_element() {
        let _ = root.set_attribute("data-t", name);
    }
    if let Some(storage) = storage() {
        let _ = storage.set_item(THEME, name);
    }
}
