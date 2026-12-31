//! What a changed bundle would do, and putting it to use.

use std::time::Duration;

use leptos::leptos_dom::helpers::TimeoutHandle;
use leptos::prelude::*;
use leptos::task::spawn_local;

use super::setup::{on_escape, Draft, Trouble};
use super::Shared;
use crate::api::{self, Check, Files, Problem, Setup};
use crate::text::number;

/// How long after the last key a check begins.
const PAUSE: Duration = Duration::from_millis(600);

/// The answer about one state of the texts.
#[derive(Clone, PartialEq)]
pub struct Checked {
    pub connector: String,
    pub files: Files,
    pub check: Check,
}

#[derive(Clone, Copy, PartialEq)]
enum Ask {
    Discard,
    Apply,
}

#[component]
pub fn Applying(setup: Memo<Setup>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let settings = shared.settings;
    let checked = shared.checked;
    let connector = Memo::new(move |_| {
        let place = settings.place.get();
        place.map(|place| place.connector).unwrap_or_default()
    });
    let draft = Memo::new(move |_| {
        let connector = connector.get();
        settings
            .drafts
            .with(|drafts| drafts.get(&connector).cloned())
    });
    let changed =
        Memo::new(move |_| draft.with(|draft| draft.as_ref().is_some_and(Draft::changed)));
    // Another revision came into use since the change began.
    let stale = Memo::new(move |_| {
        let newest = setup.with(|setup| {
            let mut all = setup.connectors.iter();
            let one = all.find(|one| one.id == connector.get())?;
            Some(one.revision.as_ref()?.number)
        });
        draft.with(|draft| {
            let base = draft.as_ref().map(|draft| draft.revision.number);
            changed.get() && newest.zip(base).is_some_and(|(newest, base)| newest > base)
        })
    });
    let check = Memo::new(move |_| {
        checked.with(|checked| {
            let checked = checked.as_ref()?;
            let same = draft.with(|draft| {
                draft
                    .as_ref()
                    .is_some_and(|draft| draft.files == checked.files)
            });
            (same && checked.connector == connector.get()).then(|| checked.check.clone())
        })
    });
    let refused = RwSignal::new(None::<Problem>);
    let busy = RwSignal::new(false);
    let asking = RwSignal::new(None::<Ask>);
    on_escape(move || {
        asking.try_set(None);
    });

    let waiting = StoredValue::new(None::<TimeoutHandle>);
    let stop = move || {
        if let Some(Some(handle)) = waiting.try_update_value(Option::take) {
            handle.clear();
        }
    };
    // What was refused is asked again with the next refresh.
    let again = Trigger::new();
    Effect::new(move |_| {
        shared.tick.track();
        if refused.with_untracked(Option::is_some) {
            again.notify();
        }
    });
    Effect::new(move |_| {
        stop();
        asking.set(None);
        again.track();
        let draft = draft.get();
        let Some(draft) = draft.filter(Draft::changed) else {
            refused.set(None);
            return;
        };
        if check.get_untracked().is_some() {
            return;
        }
        let (connector, files) = (connector.get_untracked(), draft.files);
        let ask = move || {
            spawn_local(async move {
                match api::check(&connector, &files).await {
                    Ok(check) => {
                        refused.try_set(None);
                        checked.set(Some(Checked {
                            connector,
                            files,
                            check,
                        }));
                    }
                    Err(problem) => {
                        refused.try_set(Some(problem));
                    }
                }
            });
        };
        waiting.set_value(set_timeout_with_handle(ask, PAUSE).ok());
    });
    on_cleanup(stop);

    let ready = Memo::new(move |_| {
        !busy.get()
            && changed.get()
            && !stale.get()
            && check.with(|check| check.as_ref().is_some_and(|one| one.problems.is_empty()))
    });
    let apply = move || {
        let (Some(draft), Some(check)) = (draft.get_untracked(), check.get_untracked()) else {
            return;
        };
        let connector = connector.get_untracked();
        busy.set(true);
        asking.set(None);
        spawn_local(async move {
            let automatic = check.automatic.into_iter().map(|one| one.name).collect();
            let base = draft.revision.number;
            let answer = api::apply(&connector, base, &draft.files, automatic).await;
            busy.try_set(false);
            match answer {
                Ok(()) => settings.drafts.update(|drafts| {
                    if let Some(now) = drafts.get_mut(&connector) {
                        // What was typed meanwhile is a change of it.
                        now.stored = draft.files;
                    }
                }),
                Err(problem) => {
                    // Something else changed: what was checked may not hold.
                    checked.set(None);
                    refused.try_set(Some(problem));
                }
            }
            shared.refresh();
        });
    };
    let press = move |_| {
        let automatic = check
            .with_untracked(|check| check.as_ref().is_some_and(|one| !one.automatic.is_empty()));
        if automatic {
            asking.set(Some(Ask::Apply));
        } else {
            apply();
        }
    };
    let discard = move |_| {
        asking.set(None);
        let connector = connector.get_untracked();
        settings.drafts.update(|drafts| {
            if let Some(draft) = drafts.get_mut(&connector) {
                draft.files = draft.stored.clone();
            }
        });
        // A file that was added is gone.
        settings.place.update(|place| {
            let Some(place) = place else { return };
            let known = draft.with_untracked(|draft| {
                draft
                    .as_ref()
                    .is_some_and(|draft| draft.stored.contains_key(&place.file))
            });
            if !known {
                place.file = "connector.yaml".to_owned();
            }
        });
    };
    view! {
        <div class="ap" class:on=changed>
            <div class="rs">
                {move || if !changed.get() {
                    view! { <Known setup connector=connector.get()/> }.into_any()
                } else if stale.get() {
                    view! { <p class="bad">"다른 변경이 먼저 적용됨"</p> }.into_any()
                } else if let Some(problem) = refused.get() {
                    view! { <p class="bad">{problem.text()}</p> }.into_any()
                } else {
                    match check.get() {
                        None => view! { <p class="u">"검사 중"</p> }.into_any(),
                        Some(check) => view! { <Result setup check connector=connector.get()/> }.into_any(),
                    }
                }}
            </div>
            <div class="do">
                <button class="b" disabled=move || !changed.get() || busy.get() on:click=move |_| asking.set(Some(Ask::Discard))>"되돌리기"</button>
                <button class="b p" disabled=move || !ready.get() on:click=press>"적용"</button>
                {move || asking.get().map(|ask| match ask {
                    Ask::Discard => view! {
                        <div class="pop"><button class="b" on:click=discard>"수정한 내용 버리기"</button></div>
                    }.into_any(),
                    Ask::Apply => view! {
                        <div class="pop">
                            <h3>"승인 없이 실행"</h3>
                            {check.get().into_iter().flat_map(|check| check.automatic).map(|one| {
                                let actions: Vec<_> = one.actions.iter().map(|id| shared.action(id).0).collect();
                                view! { <p><b>{shared.playbook(&one.name)}</b><small>{actions.join(", ")}</small></p> }
                            }).collect_view()}
                            <button class="b p" on:click=move |_| apply()>"자동 실행으로 적용"</button>
                        </div>
                    }.into_any(),
                })}
            </div>
        </div>
    }
}

/// What is odd about the bundle in use.
#[component]
fn Known(setup: Memo<Setup>, connector: String) -> impl IntoView {
    let one = connector.clone();
    let faults = setup.with(|setup| {
        let own = setup.warnings.iter();
        let own = own.filter(|fault| fault.connector.as_ref() == Some(&one));
        own.cloned().collect::<Vec<_>>()
    });
    faults
        .into_iter()
        .map(|fault| view! { <Trouble fault connector=connector.clone()/> })
        .collect_view()
}

#[component]
fn Result(setup: Memo<Setup>, check: Check, connector: String) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let faults = |faults: Vec<api::Fault>| {
        let faults = faults.into_iter();
        faults
            .map(|fault| view! { <Trouble fault connector=connector.clone()/> })
            .collect_view()
    };
    if !check.problems.is_empty() {
        return view! { <div class="bad">{faults(check.problems)}</div> }.into_any();
    }
    let mut new = check.warnings;
    setup.with_untracked(|setup| new.retain(|one| !setup.warnings.contains(one)));
    let trial = check.trial.map(|trial| {
        let name = |kind: Option<String>| shared.kind(kind.as_deref().unwrap_or_default());
        let moved = trial.kinds.into_iter().map(|one| {
            let ((from, _), (to, icon)) = (name(one.from), name(one.to));
            view! {
                <li><span class="u">{from}</span>" → "<super::parts::Icon path=icon/>{to}<b>{number(one.records)}</b></li>
            }
        });
        let moved = moved.collect::<Vec<_>>();
        let same = moved.is_empty() && trial.severities == 0;
        let lost = trial.unread.after > trial.unread.before;
        view! {
            <h3>{format!("최근 원본 {}건", number(trial.records))}</h3>
            <ul class="mv">
                {moved}
                {(trial.severities > 0).then(|| view! { <li>"심각도 변경"<b>{number(trial.severities)}</b></li> })}
                {(same && !lost && trial.records > 0).then(|| view! { <li class="u">"유형과 심각도 변화 없음"</li> })}
                {lost.then(|| view! {
                    <li class="bad" title=trial.unread.reason>"변환 실패 "{number(trial.unread.before)}" → "{number(trial.unread.after)}</li>
                })}
            </ul>
        }
    });
    view! { {trial}{faults(new)} }.into_any()
}
