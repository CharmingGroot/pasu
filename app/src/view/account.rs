//! Signing in, and who is signed in.

use std::time::Duration;

use leptos::ev;
use leptos::html;
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos::wasm_bindgen::JsCast;

use super::opening::{place_of, Place};
use super::parts::{Icon, Mark, Send};
use super::setup::on_escape;
use super::{set_theme, stored_theme, Page, Shared};
use crate::api::{self, Known, Level, Permission, Problem, Purpose, Resource, Storage};
use crate::names;
use crate::text::{clock, day, number, size};

/// The app and the server have the same limits.
const MIN_PASSWORD: usize = 12;
const MAX_PASSWORD: &str = "128";
/// The account that a new server has.
const FIRST: &str = "admin";
const OWN: &str = concat!("v", env!("CARGO_PKG_VERSION"));
const NEW: &str = "새 비밀번호 (12자 이상)";
const SHORT: &str = "비밀번호는 12자 이상";
const AGAIN: &str = "새 비밀번호 확인";

/// A field of a form.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum At {
    Token,
    Name,
    /// The password that there is.
    Current,
    New,
    Again,
}

/// What is wrong with what was typed, and where.
type Fault = (At, &'static str);

fn missing(at: At, text: &str) -> Option<Fault> {
    let said = match at {
        At::Token => "API 토큰 입력 필요",
        At::Name => "이름 입력 필요",
        At::Current | At::New => "비밀번호 입력 필요",
        At::Again => "새 비밀번호 확인 입력 필요",
    };
    text.trim().is_empty().then_some((at, said))
}

/// The server has the last word. This only saves asking it.
fn unfit(new: &str, again: &str) -> Option<Fault> {
    if let Some(fault) = missing(At::New, new) {
        return Some(fault);
    }
    if new.chars().count() < MIN_PASSWORD {
        return Some((At::New, SHORT));
    }
    let differs = (new != again).then_some((At::Again, "비밀번호가 서로 다름"));
    missing(At::Again, again).or(differs)
}

/// Shows a fault and puts the cursor where it is.
fn show(fault: RwSignal<Option<Fault>>, new: Option<Fault>) -> bool {
    fault.set(new);
    if new.is_some() {
        request_animation_frame(|| {
            let wrong = document().query_selector(".connect [aria-invalid=true]");
            if let Some(field) = wrong.ok().flatten() {
                let _ = field.unchecked_into::<web_sys::HtmlElement>().focus();
            }
        });
    }
    new.is_some()
}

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
    let name = RwSignal::new(before.name.unwrap_or_else(|| FIRST.to_owned()));
    let password = RwSignal::new(String::new());
    let again = RwSignal::new(String::new());
    let token = RwSignal::new(String::new());
    let mode = RwSignal::new(None::<Purpose>);
    let busy = RwSignal::new(false);
    let fault = RwSignal::new(None::<Fault>);
    let leaves = RwSignal::new(false);
    let at_password = NodeRef::<html::Input>::new();
    let turn = move |to: Mode| {
        mode.set(to);
        fault.set(None);
        shared.problem.set(None);
    };
    let submit = move |event: ev::SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked() {
            return;
        }
        let purpose = mode.get_untracked();
        let wrong = password.with_untracked(|password| match purpose {
            None => {
                missing(At::Name, &name.get_untracked()).or_else(|| missing(At::Current, password))
            }
            Some(_) => missing(At::Token, &token.get_untracked())
                .or_else(|| missing(At::Name, &name.get_untracked()))
                .or_else(|| again.with_untracked(|again| unfit(password, again))),
        });
        if show(fault, wrong) {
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
    Effect::new(move |_| {
        if let Some(field) = at_password.get() {
            let _ = field.focus();
        }
    });
    let said = move || {
        if let Some((_, text)) = fault.get() {
            return Some(text);
        }
        let problem = shared.problem.get();
        problem
            .filter(|one| *one != Problem::NotConnected)
            .map(Problem::text)
    };
    let wrong = move |at: At| Signal::derive(move || fault.get().is_some_and(|one| one.0 == at));
    let at_new = Signal::derive(move || match mode.get() {
        None => wrong(At::Current).get(),
        Some(_) => wrong(At::New).get(),
    });
    view! {
        <form class="connect" class:leaves=leaves novalidate on:submit=submit on:input=move |_| fault.set(None)>
            <Mark size=52/>
            <h1>{move || match mode.get() {
                None => "로그인",
                Some(Purpose::Add) => "계정 만들기",
                Some(Purpose::Reset) => "비밀번호 재설정",
            }}</h1>
            <Show when=move || mode.get().is_some()>
                <Secret name="서버의 API 토큰" value=token busy wrong=wrong(At::Token)/>
            </Show>
            <label>"이름"
                <input readonly=busy type="text" maxlength="64" spellcheck="false" autocomplete="off"
                    aria-invalid=move || wrong(At::Name).get().to_string()
                    bind:value=name/>
            </label>
            <Secret name=Signal::derive(move || if mode.get().is_some() { NEW } else { "비밀번호" })
                value=password busy at=at_password wrong=at_new/>
            <Show when=move || mode.get().is_some()>
                <Secret name=AGAIN value=again busy wrong=wrong(At::Again)/>
            </Show>
            <p class="bad" role="alert">{said}</p>
            <Send busy name=Signal::derive(move || match mode.get() {
                None => "로그인",
                Some(Purpose::Add) => "만들고 로그인",
                Some(Purpose::Reset) => "바꾸고 로그인",
            })/>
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
    /// What was typed here cannot be used.
    wrong: Signal<bool>,
) -> impl IntoView {
    let shown = RwSignal::new(false);
    view! {
        <label>{name}
            <span class="secret">
                <input readonly=busy type=move || if shown.get() { "text" } else { "password" }
                    aria-invalid=move || wrong.get().to_string() maxlength=MAX_PASSWORD autocomplete="off" autocapitalize="off"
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

/// How often to look for a newer version of the app.
const LOOK: Duration = Duration::from_secs(6 * 60 * 60);

/// What is open at the end of the menu.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shown {
    Person,
    Version,
    Storage,
}

/// The end of the menu: who is signed in, and the version of the app.
#[component]
pub fn User(known: RwSignal<Known>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let light = RwSignal::new(stored_theme().as_deref() == Some("light"));
    let open = RwSignal::new(None::<Shown>);
    let changing = RwSignal::new(false);
    let close = move || {
        open.set(None);
        changing.set(false);
    };
    let press = move |one: Shown, event: ev::MouseEvent| {
        event.stop_propagation();
        let was = open.get_untracked();
        close();
        open.set((was != Some(one)).then_some(one));
    };
    let outside = window_event_listener(ev::click, move |_| close());
    on_cleanup(move || outside.remove());
    on_escape(close);
    let newer = RwSignal::new(None::<String>);
    let look = move || {
        spawn_local(async move {
            // Without an answer, what was known stays.
            if let Ok(found) = api::newer().await {
                newer.try_set(found);
            }
        });
    };
    look();
    if let Ok(timer) = set_interval_with_handle(look, LOOK) {
        on_cleanup(move || timer.clear());
    }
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
    let stopped = move || {
        let by = shared.overview.with(|all| {
            let automation = &all.as_ref()?.automation;
            automation.stopped.then(|| automation.name.clone())
        })?;
        Some(view! {
            <button class="end room" title=by on:click=move |_| shared.show(Page::Incidents)>
                <Icon path=names::STOPPED/><span>"자동 실행 멈춤"</span>
            </button>
        })
    };
    view! {
        {stopped}
        {move || {
            let level = shared.overview.with(|all| all.as_ref().map(|all| all.storage.level));
            let (bad, name) = match level.unwrap_or_default() {
                Level::Enough => return None,
                Level::Low => (false, "디스크 부족"),
                Level::Clearing => (true, "앞당겨 삭제"),
                Level::Refusing => (true, "수신 거부"),
            };
            Some(view! {
                <button class="end room" class:bad=bad aria-expanded=move || (open.get() == Some(Shown::Storage)).to_string()
                    on:click=move |event| press(Shown::Storage, event)>
                    <Icon path=names::DISK/><span>{name}</span>
                </button>
            })
        }}
        <button class="end" aria-expanded=move || (open.get() == Some(Shown::Person)).to_string()
            on:click=move |event| press(Shown::Person, event)>
            <Icon path=names::USER/><span>{name}</span>
        </button>
        {move || if newer.with(Option::is_some) {
            view! {
                <button class="ver" title="새 버전" aria-expanded=move || (open.get() == Some(Shown::Version)).to_string()
                    on:click=move |event| press(Shown::Version, event)>
                    <Icon path=names::DOWN/>{OWN}
                </button>
            }.into_any()
        } else {
            view! { <small>{OWN}</small> }.into_any()
        }}
        <Show when=move || open.get() == Some(Shown::Version)>
            <div class="pop who" on:click=|event| event.stop_propagation()>
                <b>"새 버전"</b>
                <p class="vs">{OWN}<i>"→"</i><b>"v" {move || newer.get()}</b></p>
                <NewVersion done=close/>
            </div>
        </Show>
        <Show when=move || open.get() == Some(Shown::Storage)>
            <div class="pop who" on:click=|event| event.stop_propagation()>
                <b>"저장 공간"</b>
                <Room/>
            </div>
        </Show>
        <Show when=move || open.get() == Some(Shown::Person)>
            <div class="pop who" on:click=|event| event.stop_propagation()>
                <b>{name}</b>
                <Show when=move || changing.get() fallback=move || view! {
                    <button on:click=move |_| {
                        light.update(|light| *light = !*light);
                        set_theme(light.get_untracked());
                    }>{move || if light.get() { "어두운 테마" } else { "밝은 테마" }}</button>
                    <button on:click=move |event| press(Shown::Storage, event)>"저장 공간"</button>
                    <button on:click=move |_| changing.set(true)>"비밀번호 변경"</button>
                    <button on:click=leave>"로그아웃"</button>
                }>
                    <NewPassword done=move || changing.set(false)/>
                </Show>
            </div>
        </Show>
    }
}

/// The disk of the server, and the events that are no longer there.
#[component]
fn Room() -> impl IntoView {
    let shared = expect_context::<Shared>();
    let found = RwSignal::new(None::<Result<Storage, Problem>>);
    Effect::new(move |_| {
        // Read again with every refresh of the page.
        shared.tick.track();
        spawn_local(async move {
            let answer = api::read(&Resource::Storage).await;
            found.try_set(Some(answer));
        });
    });
    move || {
        let storage = match found.get()? {
            Ok(storage) => storage,
            Err(problem) => {
                return Some(view! { <p class="bad" role="alert">{problem.text()}</p> }.into_any())
            }
        };
        let lost = |cause: &str| -> i64 {
            let of = storage.losses.iter().filter(|one| one.cause == cause);
            of.map(|one| one.records).sum()
        };
        let api::Room {
            level,
            free_bytes,
            disk_bytes,
        } = storage.room;
        let used = storage
            .database
            .bytes
            .saturating_sub(storage.database.reusable_bytes);
        let free = free_bytes.zip(disk_bytes).filter(|(_, disk)| *disk > 0);
        Some(
            view! {
                {free.map(|(free, disk)| {
                    let used = disk.saturating_sub(free) as f64 / disk as f64 * 100.0;
                    view! {
                        <div class="gauge" class:low=level == Level::Low class:full=matches!(level, Level::Clearing | Level::Refusing)>
                            <i style=format!("width:{used:.1}%")></i>
                        </div>
                    }
                })}
                <dl>
                    {free.map(|(free, disk)| view! { <dt>"디스크 사용"</dt><dd>{size(disk.saturating_sub(free))}" / "{size(disk)}</dd> })}
                    <dt>"데이터베이스"</dt><dd>{size(used)}</dd>
                    <dt>"최초 이벤트"</dt><dd>{storage.oldest_received_at.map_or("없음".to_owned(), day)}</dd>
                    <dt>"기간 지나 삭제"</dt><dd>{number(lost("age"))}</dd>
                    <dt>"앞당겨 삭제"</dt><dd>{number(lost("space"))}</dd>
                    <dt>"수신 거부"</dt><dd>{number(lost("refused"))}</dd>
                    {storage.backup.map(backup)}
                    {storage.restorations.first().map(|one| view! {
                        <dt>"복원으로 빠진 기간"</dt>
                        <dd>{moment(one.backup_at)}" – "<br/>{moment(one.restored_at)}</dd>
                    })}
                </dl>
            }
            .into_any(),
        )
    }
}

fn moment(at: i64) -> String {
    format!("{} {}", day(at), clock(at))
}

/// The last copy of the database, and why there is no newer one.
fn backup(known: api::Backup) -> impl IntoView {
    let failed = known.failure.map(|one| match one.reason.as_str() {
        "space" => "공간 부족",
        _ => "저장 오류",
    });
    view! {
        <dt>"마지막 백업"</dt>
        <dd>{known.last.map_or("없음".to_owned(), |last| moment(last.at))}</dd>
        <dt>"보관 중인 백업"</dt><dd>{known.count}"개"</dd>
        {failed.map(|why| view! { <dt>"백업 실패"</dt><dd class="bad">{why}</dd> })}
    }
}

#[component]
fn NewVersion(done: impl Fn() + Copy + Send + Sync + 'static) -> impl IntoView {
    let failed = RwSignal::new(false);
    let open = move |_| {
        spawn_local(async move {
            match api::download().await {
                Ok(()) => done(),
                Err(_) => {
                    failed.try_set(true);
                }
            }
        });
    };
    view! {
        <Show when=move || failed.get()><p class="bad" role="alert">"페이지를 열지 못함"</p></Show>
        <button class="b p" on:click=open>"내려받기"</button>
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
    let fault = RwSignal::new(None::<Fault>);
    let wrong = move |at: At| Signal::derive(move || fault.get().is_some_and(|one| one.0 == at));
    let submit = move |event: ev::SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked() {
            return;
        }
        let missing = missing(At::Current, &current.get_untracked());
        let found = missing.or_else(|| {
            password.with_untracked(|new| again.with_untracked(|again| unfit(new, again)))
        });
        said.set(found.map(|one| one.1));
        if show(fault, found) {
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
        <form class="connect" novalidate on:submit=submit on:input=move |_| { fault.set(None); said.set(None); }>
            <Secret name="현재 비밀번호" value=current busy wrong=wrong(At::Current)/>
            <Secret name=NEW value=password busy wrong=wrong(At::New)/>
            <Secret name=AGAIN value=again busy wrong=wrong(At::Again)/>
            <Show when=move || said.get().is_some()>
                <p class="bad" role="alert">{said}</p>
            </Show>
            <Send busy name="변경"/>
        </form>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_form_says_what_is_wrong_and_where() {
        let at = |fault: Option<Fault>| fault.map(|one| one.0);
        assert_eq!(at(missing(At::Name, " ")), Some(At::Name));
        assert_eq!(at(missing(At::Name, "a")), None);
        assert_eq!(at(unfit("", "")), Some(At::New));
        assert_eq!(unfit("short", "short"), Some((At::New, SHORT)));
        // Letters are counted, not bytes.
        assert_eq!(unfit("가나다라마", ""), Some((At::New, SHORT)));
        let long = "x".repeat(MIN_PASSWORD);
        assert_eq!(at(unfit(&long, "")), Some(At::Again));
        assert_eq!(at(unfit(&long, "other")), Some(At::Again));
        assert_eq!(unfit(&long, &long), None);
    }
}
