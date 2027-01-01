//! Signing in, and who is signed in.

use std::time::Duration;

use leptos::ev;
use leptos::html;
use leptos::prelude::*;
use leptos::task::spawn_local;

use super::opening::{place_of, Place};
use super::parts::{Icon, Mark, Send};
use super::setup::on_escape;
use super::{set_theme, stored_theme, Shared};
use crate::api::{self, Known, Permission, Problem, Purpose};
use crate::names;

/// The app and the server have the same limits.
const MIN_PASSWORD: &str = "12";
const MAX_PASSWORD: &str = "128";
const NEW: &str = "새 비밀번호 (12자 이상)";
const AGAIN: &str = "새 비밀번호 확인";

/// How long the form takes to leave. The styles have the same time.
const LEAVING: Duration = Duration::from_millis(180);

/// `None` signs in to an account that there is.
type Mode = Option<Purpose>;

#[component]
pub fn SignIn(
    known: RwSignal<Known>,
    /// Where the sign is when the form leaves.
    place: RwSignal<Place>,
) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let before = known.get_untracked();
    let returns = before.name.is_some();
    let name = RwSignal::new(before.name.unwrap_or_default());
    let password = RwSignal::new(String::new());
    let again = RwSignal::new(String::new());
    let token = RwSignal::new(String::new());
    let mode = RwSignal::new(None::<Purpose>);
    let busy = RwSignal::new(false);
    let differs = RwSignal::new(false);
    let leaves = RwSignal::new(false);
    let (at_name, at_password) = (NodeRef::<html::Input>::new(), NodeRef::<html::Input>::new());
    let turn = move |to: Mode| {
        mode.set(to);
        differs.set(false);
        shared.problem.set(None);
    };
    let submit = move |event: ev::SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked() {
            return;
        }
        let purpose = mode.get_untracked();
        differs.set(purpose.is_some() && password.get_untracked() != again.get_untracked());
        if differs.get_untracked() {
            return;
        }
        busy.set(true);
        spawn_local(async move {
            let permission = purpose.map(|purpose| Permission {
                purpose,
                token: token.get_untracked(),
            });
            let answer =
                api::sign_in(name.get_untracked(), password.get_untracked(), permission).await;
            match answer {
                Ok(now) => {
                    shared.problem.set(None);
                    // Another server can have been open before.
                    shared.overview.set(None);
                    place.set(place_of(".connect .mark"));
                    leaves.set(true);
                    set_timeout(move || known.set(now), LEAVING);
                }
                Err(problem) => {
                    busy.set(false);
                    if let Some(field) = at_password.get_untracked() {
                        if problem == Problem::Credentials {
                            let _ = field.focus();
                            field.select();
                        }
                    }
                    if problem == Problem::NoAccount {
                        mode.set(Some(Purpose::Add));
                    }
                    shared.problem.set(Some(problem));
                }
            }
        });
    };
    // The first field that has nothing yet.
    Effect::new(move |_| {
        let first = if returns { at_password } else { at_name };
        if let Some(field) = first.get() {
            let _ = field.focus();
        }
    });
    let said = move || {
        if differs.get() {
            return Some("비밀번호가 서로 다름");
        }
        let problem = shared.problem.get();
        problem
            .filter(|one| *one != Problem::NotConnected)
            .map(Problem::text)
    };
    let minimum = move || mode.get().map(|_| MIN_PASSWORD);
    view! {
        <form class="connect" class:leaves=leaves on:submit=submit>
            <Mark size=52/>
            <h1>{move || match mode.get() {
                None => "로그인",
                Some(Purpose::Add) => "계정 만들기",
                Some(Purpose::Reset) => "비밀번호 재설정",
            }}</h1>
            <Show when=move || mode.get().is_some()>
                <Secret name="서버의 API 토큰" value=token busy/>
            </Show>
            <label>"이름"
                <input readonly=busy type="text" required maxlength="64" spellcheck="false" autocomplete="off"
                    node_ref=at_name bind:value=name/>
            </label>
            <Secret name=Signal::derive(move || if mode.get().is_some() { NEW } else { "비밀번호" })
                value=password busy at=at_password minimum=Signal::derive(minimum)/>
            <Show when=move || mode.get().is_some()>
                <Secret name=AGAIN value=again busy/>
            </Show>
            <Send busy name=Signal::derive(move || match mode.get() {
                None => "로그인",
                Some(Purpose::Add) => "만들고 로그인",
                Some(Purpose::Reset) => "바꾸고 로그인",
            })/>
            <p class="bad" role="alert">{said}</p>
            <div class="ways">
                <Show when=move || mode.get().is_some()>
                    <button type="button" disabled=busy on:click=move |_| turn(None)>"로그인"</button>
                </Show>
                <Show when=move || mode.get() != Some(Purpose::Add)>
                    <button type="button" disabled=busy on:click=move |_| turn(Some(Purpose::Add))>"계정 만들기"</button>
                </Show>
                <Show when=move || mode.get() != Some(Purpose::Reset)>
                    <button type="button" disabled=busy on:click=move |_| turn(Some(Purpose::Reset))>"비밀번호 재설정"</button>
                </Show>
            </div>
        </form>
    }
}

/// A field that hides its text until the person wants to see it.
#[component]
fn Secret(
    #[prop(into)] name: Signal<&'static str>,
    value: RwSignal<String>,
    busy: RwSignal<bool>,
    #[prop(optional)] at: NodeRef<html::Input>,
    #[prop(optional)] minimum: Signal<Option<&'static str>>,
) -> impl IntoView {
    let shown = RwSignal::new(false);
    view! {
        <label>{name}
            <span class="secret">
                <input readonly=busy type=move || if shown.get() { "text" } else { "password" } required
                    minlength=minimum maxlength=MAX_PASSWORD autocomplete="off" autocapitalize="off"
                    spellcheck="false" node_ref=at bind:value=value/>
                <button type="button" class:none=move || value.with(String::is_empty)
                    title=move || if shown.get() { "숨기기" } else { "보기" }
                    aria-pressed=move || shown.get().to_string()
                    // The field keeps the cursor.
                    on:mousedown=|event| event.prevent_default()
                    on:click=move |_| shown.update(|shown| *shown = !*shown)>
                    <Icon path=names::EYE/>
                </button>
            </span>
        </label>
    }
}

/// The end of the menu: who is signed in, and the version of the app.
#[component]
pub fn User(known: RwSignal<Known>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let light = RwSignal::new(stored_theme().as_deref() == Some("light"));
    let open = RwSignal::new(false);
    let changing = RwSignal::new(false);
    let close = move || {
        open.set(false);
        changing.set(false);
    };
    let outside = window_event_listener(ev::click, move |_| close());
    on_cleanup(move || outside.remove());
    on_escape(close);
    let name = move || known.with(|known| known.name.clone());
    let leave = move |_| {
        spawn_local(async move {
            let answer = api::sign_out().await;
            if answer.is_ok() {
                shared.overview.set(None);
                shared.incident.set(None);
                shared.asset.set(None);
                shared.settings.clear();
                known.update(|known| known.connected = false);
            }
            shared.problem.set(answer.err());
        });
    };
    view! {
        <button class="end" aria-expanded=move || open.get().to_string()
            on:click=move |event| {
                event.stop_propagation();
                if open.get_untracked() { close() } else { open.set(true) }
            }>
            <Icon path=names::USER/><span>{name}</span>
        </button>
        <small>"v" {env!("CARGO_PKG_VERSION")}</small>
        <Show when=move || open.get()>
            <div class="pop who" on:click=|event| event.stop_propagation()>
                <b>{name}</b>
                <Show when=move || changing.get() fallback=move || view! {
                    <button on:click=move |_| {
                        light.update(|light| *light = !*light);
                        set_theme(light.get_untracked());
                    }>{move || if light.get() { "어두운 테마" } else { "밝은 테마" }}</button>
                    <button on:click=move |_| changing.set(true)>"비밀번호 변경"</button>
                    <button on:click=leave>"로그아웃"</button>
                }>
                    <NewPassword done=move || changing.set(false)/>
                </Show>
            </div>
        </Show>
    }
}

#[component]
fn NewPassword(done: impl Fn() + Copy + Send + Sync + 'static) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let current = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let again = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let said = RwSignal::new(None::<&'static str>);
    let submit = move |event: ev::SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked() {
            return;
        }
        if password.get_untracked() != again.get_untracked() {
            said.set(Some("비밀번호가 서로 다름"));
            return;
        }
        busy.set(true);
        spawn_local(async move {
            let answer =
                api::change_password(current.get_untracked(), password.get_untracked()).await;
            // The menu can be closed by now.
            busy.try_set(false);
            match answer {
                Ok(()) => done(),
                Err(Problem::Session) => shared.problem.set(Some(Problem::Session)),
                Err(problem) => {
                    said.try_set(Some(problem.text()));
                }
            }
        });
    };
    view! {
        <form class="connect" on:submit=submit>
            <Secret name="현재 비밀번호" value=current busy/>
            <Secret name=NEW value=password busy minimum=Signal::derive(|| Some(MIN_PASSWORD))/>
            <Secret name=AGAIN value=again busy/>
            <Show when=move || said.get().is_some()>
                <p class="bad" role="alert">{said}</p>
            </Show>
            <Send busy name="변경"/>
        </form>
    }
}
