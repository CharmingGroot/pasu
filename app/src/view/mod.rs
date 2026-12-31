//! The frame of all screens: the menu, the connection and shared parts.

mod applying;
mod assets;
mod editor;
mod events;
mod flows;
mod handling;
mod incidents;
mod keys;
mod moving;
mod parts;
mod review;
mod search;
mod setup;
mod status;

use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::api::{self, Labels, Overview, Period, Problem, Resource, State};
use crate::data::Model;
use crate::names;
use crate::web::Node;
use applying::Checked;
use parts::Icon;
use search::Sought;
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

/// What all screens read.
#[derive(Clone, Copy)]
pub struct Shared {
    pub page: RwSignal<Page>,
    pub period: RwSignal<Period>,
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
    /// The asset that is open.
    pub asset: RwSignal<Option<i64>>,
}

impl Shared {
    fn new() -> Self {
        let overview = RwSignal::new(None::<Overview>);
        Self {
            page: RwSignal::new(Page::Status),
            period: RwSignal::new(Period::Day),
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

    pub fn show_incidents(self, state: State) {
        self.in_incidents.clear();
        self.state.set(state);
        self.incident.set(None);
        self.page.set(Page::Incidents);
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
    // `None` until the window answered.
    let connected = RwSignal::new(None::<bool>);
    let address = RwSignal::new(String::new());
    spawn_local(async move {
        let known = api::known().await;
        if let Ok(known) = &known {
            address.set(known.address.clone().unwrap_or_default());
        }
        connected.set(Some(known.is_ok_and(|known| known.connected)));
    });
    Effect::new(move |_| {
        if matches!(
            shared.problem.get(),
            Some(Problem::NotConnected | Problem::Token)
        ) {
            connected.set(Some(false));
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
    // A refused token leaves the form, and what was typed, as it is.
    let shown = Memo::new(move |_| connected.get());
    view! {
        {move || match shown.get() {
            None => ().into_any(),
            Some(false) => view! { <Connect address connected/> }.into_any(),
            Some(true) => view! { <Screens address connected/> }.into_any(),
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
fn Connect(address: RwSignal<String>, connected: RwSignal<Option<bool>>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let token = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let submit = move |event: ev::SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        spawn_local(async move {
            let answer = api::connect(address.get_untracked(), token.get_untracked()).await;
            busy.set(false);
            shared.problem.set(answer.err());
            if answer.is_ok() {
                token.set(String::new());
                connected.set(Some(true));
            }
        });
    };
    view! {
        <form class="connect" on:submit=submit>
            <parts::Mark size=52/>
            <h1>"서버 연결"</h1>
            <label>"주소"<input type="url" required placeholder="https://" spellcheck="false" autocomplete="off" bind:value=address/></label>
            <label>"API 토큰"<input type="password" required autocomplete="off" bind:value=token/></label>
            <button class="b p" disabled=busy>"연결"</button>
            <p class="bad" role="alert">
                {move || shared.problem.get().filter(|one| *one != Problem::NotConnected).map(Problem::text)}
            </p>
        </form>
    }
}

#[component]
fn Screens(address: RwSignal<String>, connected: RwSignal<Option<bool>>) -> impl IntoView {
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
    let light = RwSignal::new(stored_theme().as_deref() == Some("light"));
    let popup = RwSignal::new(false);
    let closed = window_event_listener(ev::click, move |_| popup.set(false));
    on_cleanup(move || closed.remove());
    let leave = move |_| {
        spawn_local(async move {
            let answer = api::disconnect().await;
            if answer.is_ok() {
                shared.overview.set(None);
                shared.incident.set(None);
                shared.asset.set(None);
                shared.settings.clear();
                connected.set(Some(false));
            }
            shared.problem.set(answer.err());
        });
    };
    let menu = move |page: Page, name: &'static str, icon: &'static str| {
        view! {
            <button aria-current=move || (shared.page.get() == page).then_some("page")
                on:click=move |_| shared.show(page)>
                <Icon path=icon/>{name}
            </button>
        }
    };
    view! {
        <nav id="rail">
            <parts::Mark size=30/>
            {menu(Page::Status, "현황", names::FLOW)}
            {menu(Page::Incidents, "인시던트", names::CASE)}
            {menu(Page::Assets, "자산", names::ASSETS)}
            {menu(Page::Events, "이벤트", names::LIST)}
            {menu(Page::Setup, "관리", names::SLIDERS)}
            <button class="end" aria-expanded=move || popup.get().to_string()
                on:click=move |event| { event.stop_propagation(); popup.update(|open| *open = !*open) }>
                <Icon path=names::PLUG/>"서버"
            </button>
            <button on:click=move |_| {
                light.update(|light| *light = !*light);
                set_theme(light.get_untracked());
            }>
                <Icon path=names::THEME/>"화면"
            </button>
        </nav>
        <Show when=move || popup.get()>
            <div class="pop" on:click=|event| event.stop_propagation()>
                <b>{address}</b>
                <button class="b" on:click=leave>"연결 해제"</button>
            </div>
        </Show>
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
