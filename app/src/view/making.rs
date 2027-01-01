//! Making a connector from records that somebody has at hand.

use std::collections::BTreeSet;
use std::time::Duration;

use leptos::prelude::*;
use leptos::task::spawn_local;

use super::adding::{Reached, Received};
use super::events::Severity;
use super::parts::{Icon, Reason};
use super::setup::on_escape;
use super::Shared;
use crate::api::{self, At, Choices, Counted, Draft, Drafted, Overview, Problem, Sample, Setup};
use crate::text::{actor, number, offset, target, time};
use crate::web::{Node, Stage};
use crate::{names, text};

/// How long after the last key the server is asked.
const PAUSE: Duration = Duration::from_millis(250);
const MAX_ID: usize = 64;
/// Hours from UTC.
const OFFSETS: std::ops::RangeInclusive<i32> = -12..=14;
const LEVELS: [&str; 5] = ["info", "low", "medium", "high", "critical"];

/// What was typed and decided. It stays while another page is open.
#[derive(Clone, Copy)]
pub struct Making {
    title: RwSignal<String>,
    /// `None` while it follows from the title.
    id: RwSignal<Option<String>>,
    sample: RwSignal<String>,
    offset: RwSignal<Option<String>>,
    choices: RwSignal<Option<Choices>>,
    draft: RwSignal<Option<Draft>>,
}

impl Making {
    pub fn new() -> Self {
        Self {
            title: RwSignal::new(String::new()),
            id: RwSignal::new(None),
            sample: RwSignal::new(String::new()),
            offset: RwSignal::new(None),
            choices: RwSignal::new(None),
            draft: RwSignal::new(None),
        }
    }

    pub fn clear(self) {
        self.title.set(String::new());
        self.id.set(None);
        self.sample.set(String::new());
        self.offset.set(None);
        self.choices.set(None);
        self.draft.set(None);
    }
}

/// What a path can be used for.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Use {
    Field(String),
    Kind,
    Id,
}

impl Use {
    fn of(self, choices: &Choices) -> Option<&String> {
        match self {
            Self::Field(name) => choices.fields.get(&name),
            Self::Kind => choices.kind.as_ref(),
            Self::Id => choices.event_id.as_ref(),
        }
    }

    /// What was said about the values of the path before is forgotten.
    fn put(self, choices: &mut Choices, path: Option<String>) {
        match self {
            Self::Field(name) => {
                if name == SEVERITY {
                    choices.severities.clear();
                }
                match path {
                    Some(path) => choices.fields.insert(name, path),
                    None => choices.fields.remove(&name),
                };
            }
            Self::Kind => {
                choices.kinds.clear();
                choices.kind = path;
            }
            Self::Id => choices.event_id = path,
        }
    }
}

const TIME: &str = "occurred_at";
const SEVERITY: &str = "source_severity";
const MESSAGE: &str = "message";
/// Agents have their own connectors.
const RUN: &str = "run";

/// The rows that are always there.
fn uses() -> Vec<(Use, &'static str)> {
    let field = |id: &str| Use::Field(id.to_owned());
    let subjects = names::SUBJECTS.iter().filter(|one| one.0 != RUN);
    [
        (field(TIME), "시각"),
        (field(SEVERITY), "심각도"),
        (Use::Kind, "유형"),
        (field(MESSAGE), "내용"),
    ]
    .into_iter()
    .chain(subjects.map(|(id, name, _)| (field(id), *name)))
    .chain([(Use::Id, "고유 ID")])
    .collect()
}

fn is_id(text: &str) -> bool {
    let is_part = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    (1..=MAX_ID).contains(&text.len()) && text.chars().all(is_part)
}

/// An id from a title, if that has letters for one, and otherwise a free one.
fn id_from(title: &str, taken: &BTreeSet<String>) -> String {
    let words = title.split(|c: char| !c.is_ascii_alphanumeric());
    let words: Vec<_> = words.filter(|word| !word.is_empty()).collect();
    let id = words.join("-").to_ascii_lowercase();
    if is_id(&id) {
        return id;
    }
    let mut ids = (1..).map(|number| format!("custom-{number}"));
    ids.find(|id| !taken.contains(id)).unwrap_or_default()
}

/// `/a/b` as `a.b`.
fn plain(path: &str) -> String {
    let path = path.strip_prefix('/').unwrap_or(path);
    path.replace('/', ".").replace("~1", "/").replace("~0", "~")
}

#[component]
pub fn Own(setup: Memo<Setup>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let settings = shared.settings;
    let making = settings.making;
    let Making {
        title,
        sample,
        choices,
        draft,
        ..
    } = making;
    let taken = Memo::new(move |_| {
        setup.with(|setup| {
            let ids = setup.connectors.iter().map(|one| one.id.clone());
            ids.collect::<BTreeSet<_>>()
        })
    });
    let id = Memo::new(move |_| {
        let typed = making.id.get();
        typed.unwrap_or_else(|| title.with(|title| taken.with(|taken| id_from(title, taken))))
    });
    let zone = move || making.offset.get().unwrap_or_else(offset);
    let refused = RwSignal::new(None::<Problem>);
    let busy = RwSignal::new(false);
    let note = RwSignal::new(String::new());
    // The id, the title, and when it began.
    let added = RwSignal::new(None::<(String, String, i64)>);
    let token = RwSignal::new(None::<String>);

    let turn = StoredValue::new(0_u32);
    let waits = RwSignal::new(false);
    let ask = move || {
        turn.update_value(|turn| *turn = turn.wrapping_add(1));
        let mine = turn.get_value();
        let is_last = move || turn.try_get_value() == Some(mine);
        refused.set(None);
        if sample.with_untracked(|sample| sample.trim().is_empty()) {
            waits.set(false);
            draft.set(None);
            return;
        }
        waits.set(true);
        set_timeout(
            move || {
                if !is_last() {
                    return;
                }
                let name = id.get_untracked();
                let wanted = Sample {
                    title: Some(title.get_untracked().trim().to_owned())
                        .filter(|title| !title.is_empty())
                        .unwrap_or_else(|| name.clone()),
                    name,
                    sample: sample.get_untracked(),
                    offset: untrack(zone),
                    choices: choices.get_untracked(),
                };
                spawn_local(async move {
                    let answer = api::draft(&wanted).await;
                    if !is_last() {
                        return;
                    }
                    waits.set(false);
                    match answer {
                        Ok(found) => {
                            choices.set(Some(found.choices.clone()));
                            draft.set(Some(found));
                        }
                        Err(problem) => {
                            draft.set(None);
                            refused.set(Some(problem));
                        }
                    }
                });
            },
            PAUSE,
        );
    };
    // Names can have changed while another page was open.
    Effect::new(move |_| ask());
    let change = Callback::new(move |change: Box<dyn FnOnce(&mut Choices)>| {
        choices.update(|choices| change(choices.get_or_insert_default()));
        ask();
    });

    let is_free = Memo::new(move |_| {
        added.with(Option::is_some) || id.with(|id| taken.with(|taken| !taken.contains(id)))
    });
    let fits = Memo::new(move |_| id.with(|id| is_id(id)));
    let usable = move || {
        let is_written = draft.with(|one| one.as_ref().is_some_and(|one| one.problem.is_none()));
        is_written && is_free.get() && fits.get() && !waits.get() && !busy.get()
    };
    let add = move |_| {
        let Some(files) = draft.with_untracked(|one| one.as_ref().map(|one| one.files.clone()))
        else {
            return;
        };
        busy.set(true);
        // By the clock of the server.
        let now = |now: &Option<Overview>| now.as_ref().map_or(0, |now| now.now);
        let since = shared.overview.with_untracked(now);
        let (id, why) = (id.get_untracked(), note.get_untracked());
        let named = match title.get_untracked().trim() {
            "" => id.clone(),
            title => title.to_owned(),
        };
        spawn_local(async move {
            let answer = api::add_connector(&files, Vec::new(), &why).await;
            busy.try_set(false);
            match answer {
                Ok(given) => {
                    making.clear();
                    added.try_set(Some((id, named, since)));
                    token.try_set(Some(given.token));
                }
                Err(problem) => {
                    refused.try_set(Some(problem));
                }
            }
            shared.refresh();
        });
    };
    on_escape(move || settings.adding.set(false));

    let problems = move || {
        let wrong = match () {
            () if !fits.get() => Some("ID는 영문 소문자, 숫자, -만 가능".to_owned()),
            () if !is_free.get() => Some("이미 있는 ID".to_owned()),
            () => draft.with(|one| one.as_ref().and_then(|one| one.problem.clone())),
        };
        let wrong = wrong.or_else(|| refused.get().map(|one| one.text().to_owned()));
        wrong.map(|text| view! { <p class="bad">{text}</p> })
    };
    view! {
        <section class="make" class:done=move || added.with(Option::is_some) class:two=move || draft.with(Option::is_some)>
            {move || match added.get() {
                Some((id, named, since)) => view! {
                    <h2><Icon path=names::LINK/>{named}</h2>
                    <Reached path=format!("/v1/connectors/{id}/records") token/>
                    <Received connector=id.clone() since/>
                    <div class="ap on">
                        <div class="do">
                            <button class="b p" on:click=move |_| settings.choose(Node::new(Stage::Connector, id.clone()))>"설정 열기"</button>
                        </div>
                    </div>
                }.into_any(),
                None => view! {
                    <div class="vl">
                        <label>"이름"<input type="text" maxlength="60" autocomplete="off" spellcheck="false" prop:value=title
                            on:input=move |event| {
                                title.set(event_target_value(&event));
                                // The only kind is called like the connector.
                                choices.update(|choices| if let Some(choices) = choices.as_mut().filter(|one| one.kind.is_none()) {
                                    choices.kinds.clear();
                                });
                                ask();
                            }/></label>
                        <label>"ID"<input type="text" maxlength=MAX_ID autocomplete="off" spellcheck="false" prop:value=id
                            class:no=move || making.id.with(Option::is_none)
                            on:input=move |event| {
                                let text = event_target_value(&event);
                                making.id.set((!text.is_empty()).then_some(text));
                                ask();
                            }/></label>
                    </div>
                    <div class="io">
                        <label>"예시 JSON"{move || draft.with(|one| one.as_ref().map(|one| view! { <b>{number(one.records)}"건"</b> }))}
                            <textarea spellcheck="false" autocomplete="off" prop:value=sample
                                on:input=move |event| {
                                    sample.set(event_target_value(&event));
                                    choices.set(None);
                                    ask();
                                }></textarea>
                        </label>
                        <Show when=move || draft.with(Option::is_some)>
                            <div class="us"><Fields making change zone=Signal::derive(zone) ask=Callback::new(move |()| ask())/></div>
                        </Show>
                    </div>
                    <Show when=move || draft.with(Option::is_some)><Seen draft/></Show>
                    <div class="ap">
                        <div class="rs" role="status">{problems}</div>
                        <div class="do"><Reason note/><button class="b p" disabled=move || !usable() on:click=add>"추가"</button></div>
                    </div>
                }.into_any(),
            }}
        </section>
    }
}

type Change = Callback<Box<dyn FnOnce(&mut Choices)>>;

/// Which path is read into which field, and what its values mean.
#[component]
fn Fields(
    making: Making,
    change: Change,
    #[prop(into)] zone: Signal<String>,
    ask: Callback<()>,
) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let Making { choices, draft, .. } = making;
    let paths = Memo::new(move |_| {
        draft.with(|one| {
            one.as_ref()
                .map(|one| one.paths.clone())
                .unwrap_or_default()
        })
    });
    let counted = move |of: fn(&Draft) -> &Vec<Counted>| {
        Memo::new(move |_| draft.with(|one| one.as_ref().map(of).cloned().unwrap_or_default()))
    };
    let (severities, kinds) = (counted(|one| &one.severities), counted(|one| &one.kinds));
    let chosen = move |what: Use| {
        Memo::new(move |_| {
            let what = what.clone();
            choices.with(|choices| what.of(choices.as_ref()?).cloned())
        })
    };
    let others = Memo::new(move |_| {
        let fixed: Vec<_> = uses().into_iter().map(|one| one.0).collect();
        choices.with(|choices| {
            let names = choices.iter().flat_map(|one| one.fields.keys());
            let names = names.filter(|name| !fixed.contains(&Use::Field((*name).clone())));
            names.cloned().collect::<Vec<_>>()
        })
    });
    let values = move |path: Memo<Option<String>>| {
        move || {
            let path = path.get()?;
            paths.with(|paths| {
                let one = paths.iter().find(|one| one.path == path)?;
                Some(one.values.join("  ·  "))
            })
        }
    };
    let pick = move |what: Use, name: String, path: Memo<Option<String>>| {
        let options = move || {
            let one = |one: At| {
                let (at, shown) = (one.path.clone(), plain(&one.path));
                let is_chosen = move || path.with(|path| path.as_ref() == Some(&at));
                view! { <option value=one.path prop:selected=is_chosen>{shown}</option> }
            };
            paths.get().into_iter().map(one).collect_view()
        };
        view! {
            <select aria-label=name class:no=move || path.with(Option::is_none)
                on:change=move |event| {
                    let path = Some(event_target_value(&event)).filter(|path| !path.is_empty());
                    let what = what.clone();
                    change.run(Box::new(move |choices| what.put(choices, path)));
                }>
                <option value="" prop:selected=move || path.with(Option::is_none)>"없음"</option>
                {options}
            </select>
        }
    };
    let fixed = uses().into_iter().map(|(what, name)| {
        let path = chosen(what.clone());
        let is_time = what == Use::Field(TIME.to_owned());
        let local = move || {
            is_time && draft.with(|one| one.as_ref().is_some_and(|one| one.zoned == Some(false)))
        };
        view! {
            <li><span>{name}</span>{pick(what, name.to_owned(), path)}
                <small>{values(path)}</small>
                <Show when=local><Zone making zone ask/></Show>
            </li>
        }
    });
    let other = move |name: String| {
        let what = Use::Field(name.clone());
        let path = chosen(what.clone());
        let gone = what.clone();
        view! {
            <li><span>{name.clone()}</span>{pick(what, name.clone(), path)}
                <small>{values(path)}</small>
                <button aria-label=format!("{name} 제거") on:click=move |_| {
                    let gone = gone.clone();
                    change.run(Box::new(move |choices| gone.put(choices, None)));
                }><Icon path=names::CLOSE/></button>
            </li>
        }
    };
    let free = move || {
        let used: BTreeSet<String> = choices.with(|one| {
            one.iter()
                .flat_map(|one| one.fields.values().cloned())
                .collect()
        });
        let free = paths
            .get()
            .into_iter()
            .filter(|one| !used.contains(&one.path));
        free.map(|one| view! { <option value=one.path.clone()>{plain(&one.path)}</option> })
            .collect_view()
    };
    let more = move |event| {
        let path = event_target_value(&event);
        let found =
            paths.with_untracked(|paths| paths.iter().find(|one| one.path == path).cloned());
        if let Some(one) = found {
            change.run(Box::new(move |choices| {
                choices.fields.insert(one.name, one.path);
            }));
        }
    };
    let level = move |one: Counted| {
        let value = StoredValue::new(one.value.clone());
        let level = Memo::new(move |_| {
            let found = |one: &Choices| one.severities.get(&value.get_value()).cloned();
            choices
                .with(|one| one.as_ref().and_then(found))
                .unwrap_or_default()
        });
        let choose = LEVELS.map(|id| {
            let (name, at) = names::severity(id);
            view! {
                <button class=format!("sv v{at}") title=name aria-label=name aria-pressed=move || (level.get() == id).to_string()
                    on:click=move |_| change.run(Box::new(move |choices| {
                        choices.severities.insert(value.get_value(), id.to_owned());
                    }))><i></i></button>
            }
        });
        view! {
            <li><span>{one.value}</span><small>{number(one.records)}</small>
                <div class="sg">{choose.collect_view()}<b>{move || names::severity(&level.get()).0}</b></div>
            </li>
        }
    };
    let kind = move |value: String, shown: String, records: String| {
        let (own, label) = (value.clone(), shown.clone());
        let name = move || {
            let found = |one: &Choices| one.kinds.get(&own).cloned();
            choices
                .with(|one| one.as_ref().and_then(found))
                .unwrap_or_default()
        };
        view! {
            <li><span>{shown}</span><small>{records}</small>
                <input type="text" class="why" maxlength="60" autocomplete="off" spellcheck="false" list="known-kinds"
                    aria-label=format!("{label} 유형 이름") prop:value=name
                    on:change=move |event| {
                        let (value, name) = (value.clone(), event_target_value(&event));
                        change.run(Box::new(move |choices| { choices.kinds.insert(value, name); }));
                    }/>
            </li>
        }
    };
    let known = move || {
        let names = shared.names.with(|names| {
            let names = names.kinds.values().map(|one| one.name.clone());
            names.collect::<BTreeSet<_>>()
        });
        names
            .into_iter()
            .map(|name| view! { <option value=name></option> })
            .collect_view()
    };
    view! {
        <h3>"필드"</h3>
        <ul class="ff">
            {fixed.collect_view()}
            <For each=move || others.get() key=Clone::clone let:name>{other(name)}</For>
            <li><span></span>
                <select aria-label="필드 추가" class="no" on:change=more>
                    {move || { others.track(); view! { <option value="" selected>"필드 추가"</option> } }}
                    {free}
                </select>
            </li>
        </ul>
        <Show when=move || severities.with(|all| !all.is_empty())>
            <h3>"심각도"</h3>
            <ul class="vv"><For each=move || severities.get() key=|one| (one.value.clone(), one.records) let:one>{level(one)}</For></ul>
        </Show>
        <h3>"유형"</h3>
        <ul class="vv">
            <Show when=move || choices.with(|one| one.as_ref().is_some_and(|one| one.kind.is_none()))>
                {kind(String::new(), "전체".to_owned(), String::new())}
            </Show>
            <For each=move || kinds.get() key=|one| (one.value.clone(), one.records) let:one>
                {kind(one.value.clone(), one.value, number(one.records))}
            </For>
        </ul>
        <datalist id="known-kinds">{known}</datalist>
    }
}

/// Of times that do not say theirs.
#[component]
fn Zone(making: Making, zone: Signal<String>, ask: Callback<()>) -> impl IntoView {
    let mut all: Vec<String> = OFFSETS.map(|hours| text::offset_of(hours * 60)).collect();
    let now = zone.get_untracked();
    if !all.contains(&now) {
        all.push(now);
    }
    let one = |one: String| {
        let (value, shown) = (one.clone(), format!("UTC{one}"));
        view! { <option value=one prop:selected=move || zone.get() == value>{shown}</option> }
    };
    view! {
        <select class="zone" aria-label="시간대" on:change=move |event| {
            making.offset.set(Some(event_target_value(&event)));
            ask.run(());
        }>{all.into_iter().map(one).collect_view()}</select>
    }
}

/// The first records as the connector will read them.
#[component]
fn Seen(draft: RwSignal<Option<Draft>>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let row = move |one: Drafted, called: &std::collections::BTreeMap<String, String>| {
        match one {
        Drafted::Event(event) => {
            let (known, icon) = shared.kind(event.kind());
            let name = called.get(event.kind()).cloned().unwrap_or(known);
            let (who, what) = (actor(&event).to_owned(), target(&event));
            view! {
                <div class="tr">
                    <span class="u">{time(event.occurred_at)}</span>
                    <span class="ics"><Icon path=icon/>{name}</span>
                    <span>{who}</span><span>{what}</span>
                    <Severity id=event.severity/>
                </div>
            }
            .into_any()
        }
        Drafted::Unread(reason) => {
            view! { <div class="tr"><span class="bad">"읽지 못함"</span><span class="no">{reason}</span></div> }.into_any()
        }
    }
    };
    view! {
        <div class="se">
            <div class="tr th"><span>"시각"</span><span>"유형"</span><span>"누가"</span><span>"대상"</span><span>"심각도"</span></div>
            {move || draft.get().map(|one| one.events.into_iter().map(|event| row(event, &one.called)).collect_view())}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_follows_from_the_title() {
        let taken = ["custom-1".to_owned()].into();
        assert_eq!(id_from("My Firewall (2)", &taken), "my-firewall-2");
        assert_eq!(id_from("방화벽", &taken), "custom-2");
        assert_eq!(id_from("방화벽 FW", &taken), "fw");
        assert!(!is_id("A") && !is_id("") && !is_id(&"a".repeat(65)));
    }

    #[test]
    fn a_path_is_shown_as_its_names() {
        assert_eq!(plain("/a/b~1c~0d"), "a.b/c~d");
    }

    #[test]
    fn another_path_forgets_what_the_old_values_meant() {
        let mut choices = Choices {
            kind: Some("/a".to_owned()),
            ..Choices::default()
        };
        choices.kinds.insert("x".to_owned(), "X".to_owned());
        choices.severities.insert("3".to_owned(), "low".to_owned());
        Use::Field("host".to_owned()).put(&mut choices, Some("/h".to_owned()));
        assert_eq!((choices.kinds.len(), choices.severities.len()), (1, 1));
        Use::Kind.put(&mut choices, None);
        Use::Field(SEVERITY.to_owned()).put(&mut choices, Some("/s".to_owned()));
        assert!(choices.kinds.is_empty() && choices.severities.is_empty());
        assert_eq!(Use::Field(SEVERITY.to_owned()).of(&choices).unwrap(), "/s");
    }
}
