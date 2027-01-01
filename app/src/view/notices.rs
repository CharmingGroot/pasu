//! The notifications of this Mac: what is shown, and what a pressed one opens.

use leptos::prelude::*;
use leptos::task::spawn_local;

use super::{Page, Shared};
use crate::api::{self, Access, Notices, State, Target, Topic};
use crate::web::{Node, Stage};

const TOPICS: [(Topic, &str); 5] = [
    (Topic::Approval, "플레이북 승인 요청"),
    (Topic::Incident, "플레이북 없는 인시던트"),
    (Topic::Step, "플레이북 멈춤"),
    (Topic::Connector, "커넥터 수신 멈춤"),
    (Topic::Server, "서버 연결과 상태"),
];

/// Opens what was pressed, also when that started the app or came before the
/// person signed in.
pub fn follow(shared: Shared) {
    let open = move || {
        spawn_local(async move {
            match api::opened().await {
                Ok(Some(Target::Incident { number })) => shared.show_incident(number),
                Ok(Some(Target::Connector { id })) => {
                    shared.show_setup(Node::new(Stage::Connector, id));
                }
                Ok(Some(Target::Waiting)) => shared.show_incidents(State::Waiting),
                Ok(Some(Target::Status)) => shared.show(Page::Status),
                Ok(None) | Err(_) => {}
            }
        });
    };
    open();
    let pressed = window_event_listener_untyped("menu", move |event| {
        if super::keys::word(event).as_deref() == Some("opened") {
            open();
        }
    });
    on_cleanup(move || pressed.remove());
}

#[component]
pub fn Notifications(
    /// Known before this is shown.
    notices: RwSignal<Option<Notices>>,
) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let permission = Memo::new(move |_| {
        notices.with(|all| all.as_ref().map_or(Access::None, |all| all.permission))
    });
    let permit = move |_| {
        spawn_local(async move {
            let answer = api::permit().await;
            shared.problem.set(answer.err());
        });
    };
    let row = move |(topic, name): (Topic, &'static str)| {
        let on = Memo::new(move |_| {
            notices.with(|all| all.as_ref().is_some_and(|all| !all.off.contains(&topic)))
        });
        let press = move |_| {
            let off = on.get_untracked();
            spawn_local(async move {
                let answer = api::mute(topic, off).await;
                if answer.is_ok() {
                    notices.update(|all| {
                        if let Some(all) = all {
                            all.off.retain(|one| *one != topic);
                            all.off.extend(off.then_some(topic));
                        }
                    });
                }
                shared.problem.set(answer.err());
            });
        };
        view! {
            <button class="sw" role="switch" aria-checked=move || on.get().to_string() on:click=press>
                <span>{name}</span><i></i>
            </button>
        }
    };
    view! {
        <section class="nt">
            <div class="pm">
                <span>"macOS 알림"</span>
                {move || match permission.get() {
                    Access::Allowed => view! { <b class="ok">"허용됨"</b> }.into_any(),
                    Access::Denied => view! { <b class="bad">"차단됨"</b> }.into_any(),
                    _ => view! { <b>"허용 전"</b> }.into_any(),
                }}
                <button class="b" on:click=permit>
                    {move || if permission.get() == Access::Unasked { "허용" } else { "시스템 설정" }}
                </button>
            </div>
            <div class:dim=move || permission.get() != Access::Allowed>{TOPICS.map(row).collect_view()}</div>
        </section>
    }
}
