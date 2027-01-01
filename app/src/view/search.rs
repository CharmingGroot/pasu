//! The search of a list: words, and values to choose from. It is the same on
//! every page. The period is one of the values, where it applies.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use leptos::html::Input;
use leptos::leptos_dom::helpers::TimeoutHandle;
use leptos::prelude::*;

use super::parts::Icon;
use super::Shared;
use crate::api::Period;
use crate::names;

/// What one list is searched for.
#[derive(Clone, Copy)]
pub struct Sought {
    /// Without spaces around them, and empty for everything.
    words: RwSignal<String>,
    /// The chosen values by field. A field without one is not here.
    chosen: RwSignal<BTreeMap<&'static str, BTreeSet<String>>>,
    /// The asset that a list was opened for, which has no list to choose from.
    asset: RwSignal<Option<Choice>>,
}

impl Sought {
    pub fn new() -> Self {
        Self {
            words: RwSignal::new(String::new()),
            chosen: RwSignal::new(BTreeMap::new()),
            asset: RwSignal::new(None),
        }
    }

    /// Everything about one asset.
    pub fn about(self, asset: Choice) {
        self.clear();
        self.choose("asset", &asset.id);
        self.asset.set(Some(asset));
    }

    pub fn asset_field(self) -> Field {
        Field {
            id: "asset",
            name: "자산",
            choices: self.asset.get().into_iter().collect(),
        }
    }

    /// Only this value of the field.
    fn choose(self, field: &'static str, value: &str) {
        let only = BTreeSet::from([value.to_owned()]);
        self.chosen.update(|all| {
            all.insert(field, only);
        });
    }

    pub fn clear(self) {
        self.words.set(String::new());
        self.chosen.set(BTreeMap::new());
        self.asset.set(None);
    }

    /// Forgets the values of all other fields.
    pub fn keep(self, fields: &[Field]) {
        let known = |id: &str| fields.iter().any(|field| field.id == id);
        if self
            .chosen
            .with_untracked(|all| !all.keys().all(|id| known(id)))
        {
            self.chosen.update(|all| all.retain(|id, _| known(id)));
        }
    }

    pub fn track(self) {
        self.words.track();
        self.chosen.track();
    }

    /// Whether it leaves anything out.
    pub fn any(self) -> bool {
        self.words.with(|words| !words.is_empty()) || self.chosen.with(|all| !all.is_empty())
    }

    /// The words as a request has them.
    pub fn words(self) -> Option<String> {
        Some(self.words.get()).filter(|words| !words.is_empty())
    }

    /// The values of a field as a request has them.
    pub fn values(self, field: &str) -> Option<String> {
        self.chosen.with(|all| {
            let values = all.get(field)?.iter().map(String::as_str);
            Some(values.collect::<Vec<_>>().join(","))
        })
    }

    /// Whether something with these values of the field stays in the list.
    pub fn has<'a>(self, field: &str, mut values: impl Iterator<Item = &'a str>) -> bool {
        self.chosen.with(|all| {
            let wanted = all.get(field);
            wanted.is_none_or(|wanted| values.any(|value| wanted.contains(value)))
        })
    }

    fn chose(self, field: &str, value: &str) -> bool {
        self.chosen
            .with(|all| all.get(field).is_some_and(|values| values.contains(value)))
    }

    fn press(self, field: &'static str, value: &str) {
        self.chosen.update(|all| {
            let values = all.entry(field).or_default();
            if !values.remove(value) {
                values.insert(value.to_owned());
            }
            all.retain(|_, values| !values.is_empty());
        });
    }
}

/// Something that a list can be narrowed by.
#[derive(Clone, PartialEq)]
pub struct Field {
    pub id: &'static str,
    pub name: &'static str,
    pub choices: Vec<Choice>,
}

#[derive(Clone, PartialEq)]
pub struct Choice {
    pub id: String,
    pub name: String,
    pub sign: Sign,
}

/// What is in front of a name.
#[derive(Clone, Copy, PartialEq)]
pub enum Sign {
    None,
    Icon(&'static str),
    Severity(usize),
}

impl Field {
    /// The severities, the worst first.
    pub fn severity(name: &'static str) -> Self {
        let choice = |id: &str| {
            let (name, level) = names::severity(id);
            Choice {
                id: id.to_owned(),
                name: name.to_owned(),
                sign: Sign::Severity(level),
            }
        };
        Self {
            id: "severity",
            name,
            choices: ["critical", "high", "medium", "low", "info"]
                .map(choice)
                .into(),
        }
    }

    /// Fixed values with their names.
    pub fn of(id: &'static str, name: &'static str, choices: &[(&str, &str)]) -> Self {
        let choice = |(id, name): &(&str, &str)| Choice {
            id: (*id).to_owned(),
            name: (*name).to_owned(),
            sign: Sign::None,
        };
        Self {
            id,
            name,
            choices: choices.iter().map(choice).collect(),
        }
    }
}

#[component]
pub fn Search(
    sought: Sought,
    #[prop(into)] fields: Signal<Vec<Field>>,
    #[prop(optional, into)] dated: Signal<Time>,
) -> impl IntoView {
    view! {
        <div class="sr"><Filter sought fields dated/><Find words=sought.words/></div>
    }
}

/// What the period does to a list.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Time {
    #[default]
    None,
    /// There is always one, the same for all lists.
    Usual,
    /// Everything is shown until one is chosen: what is old still needs someone.
    Any,
}

/// The period alone, for a page without a list.
#[component]
pub fn Dated() -> impl IntoView {
    let none = Signal::derive(Vec::new);
    view! {
        <div class="sr"><Filter sought=Sought::new() fields=none dated=Signal::stored(Time::Usual)/></div>
    }
}

const PERIODS: [(Period, &str); 3] = [
    (Period::Hour, "1시간"),
    (USUAL, "24시간"),
    (Period::Week, "7일"),
];
/// The period without a choice.
pub const USUAL: Period = Period::Day;

/// A longer field has a line of its own, in several columns.
const TALL: usize = 8;

/// The values to choose from. Several of one field widen the list, and another
/// field narrows it. The closed button always shows the period: no number is
/// without its time.
#[component]
fn Filter(sought: Sought, fields: Signal<Vec<Field>>, dated: Signal<Time>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let open = shared.filtering;
    // Without a period, and without one that was chosen.
    let period = move || match dated.get() {
        Time::None => None,
        Time::Usual => Some(Some(shared.period.get())),
        Time::Any => Some(shared.active.get()),
    };
    let choose = move |one: Option<Period>| match dated.get_untracked() {
        Time::None => {}
        Time::Usual => shared.period.set(one.unwrap_or(USUAL)),
        Time::Any => shared.active.set(one),
    };
    let lasts = move || {
        let now = period()?;
        let name = PERIODS.iter().find(|one| Some(one.0) == now);
        Some(name.map_or("전체 기간", |one| one.1))
    };
    super::parts::close_outside(".flt", open);
    let chosen = Memo::new(move |_| {
        fields.with(|fields| {
            let all = fields
                .iter()
                .flat_map(|field| field.choices.iter().map(move |one| (field.id, one)));
            let all = all.filter(|(field, one)| sought.chose(field, &one.id));
            let first = lasts().map(str::to_owned).into_iter();
            first
                .chain(all.map(|(_, one)| one.name.clone()))
                .collect::<Vec<_>>()
                .join(", ")
        })
    });
    let any = Memo::new(move |_| {
        sought.chosen.with(|all| !all.is_empty())
            || match dated.get() {
                Time::None => false,
                Time::Usual => shared.period.get() != USUAL,
                Time::Any => shared.active.with(Option::is_some),
            }
    });
    let clear = move |_| {
        sought.chosen.set(BTreeMap::new());
        choose(None);
    };
    let periods = move || {
        let one = |(one, name): (Option<Period>, &'static str)| {
            view! {
                <button class="fa" aria-pressed=move || (period() == Some(one)).to_string()
                    on:click=move |_| choose(one)><span>{name}</span></button>
            }
        };
        let all = (dated.get() == Time::Any).then_some((None, "전체"));
        let all = all
            .into_iter()
            .chain(PERIODS.map(|(one, name)| (Some(one), name)));
        view! {
            <div role="group" aria-label="기간">
                <h3>"기간"</h3>
                <div class="ch plain">{all.map(one).collect_view()}</div>
            </div>
        }
    };
    let choice = move |field: &'static str, one: Choice| {
        let id = one.id.clone();
        let sign = match one.sign {
            Sign::None => ().into_any(),
            Sign::Icon(path) => view! { <Icon path=path/> }.into_any(),
            Sign::Severity(level) => {
                view! { <span class=format!("sv v{level}")><i></i></span> }.into_any()
            }
        };
        view! {
            <button class="fa" aria-pressed=move || sought.chose(field, &id).to_string()
                on:click=move |_| sought.press(field, &one.id)>{sign}<span>{one.name}</span></button>
        }
    };
    let column = move |field: Field| {
        let plain = field.choices.iter().all(|one| one.sign == Sign::None);
        let long = field.choices.len() > TALL;
        let choices = field.choices.into_iter();
        view! {
            <div role="group" class:long=long aria-label=field.name>
                <h3>{field.name}</h3>
                <div class="ch" class:plain=plain>{choices.map(|one| choice(field.id, one)).collect_view()}</div>
            </div>
        }
    };
    view! {
        <div class="flt" class:on=any>
            <button aria-expanded=move || open.get().to_string() title=chosen
                on:click=move |_| open.update(|open| *open = !*open)>
                <Icon path=names::NARROWED/>
                <span>{move || if any.get() { chosen.get() } else { "필터".to_owned() }}</span>
                {move || if any.get() { None } else { lasts() }.map(|name| view! { <small>{name}</small> })}
            </button>
            <Show when=move || any.get()>
                <button aria-label="필터 지우기" on:click=clear><Icon path=names::CLOSE/></button>
            </Show>
            <Show when=move || open.get()>
                <div class="pop">
                    {move || (dated.get() != Time::None).then(periods)}
                    {move || fields.get().into_iter().filter(|field| !field.choices.is_empty()).map(column).collect_view()}
                </div>
            </Show>
        </div>
    }
}

/// A list without rows: nothing is there, or nothing fits what was asked for.
#[component]
pub fn Nothing(
    narrowed: Signal<bool>,
    clear: impl Fn() + Copy + Send + Sync + 'static,
) -> impl IntoView {
    view! {
        <Show when=move || narrowed.get() fallback=|| view! { <p class="no">"없음"</p> }>
            <div class="nr" role="status">
                <span>"조건에 맞는 결과 없음"</span>
                <button class="b" on:click=move |_| clear()>"조건 지우기"</button>
            </div>
        </Show>
    }
}

/// How long after the last key a search begins.
const PAUSE: Duration = Duration::from_millis(250);

/// The field for words.
#[component]
fn Find(words: RwSignal<String>) -> impl IntoView {
    let field = NodeRef::<Input>::new();
    let typed = RwSignal::new(!words.with_untracked(String::is_empty));
    let waiting = StoredValue::new(None::<TimeoutHandle>);
    let value = move || {
        field
            .get_untracked()
            .map(|field| field.value())
            .unwrap_or_default()
    };
    let stop = move || {
        if let Some(Some(handle)) = waiting.try_update_value(Option::take) {
            handle.clear();
        }
    };
    let search = move || {
        stop();
        let new = value().trim().to_owned();
        if words.with_untracked(|words| *words != new) {
            words.set(new);
        }
    };
    let clear = move || {
        if let Some(field) = field.get_untracked() {
            field.set_value("");
            let _ = field.focus();
        }
        typed.set(false);
        search();
    };
    // Another part of the page can change the words. What is typed is left
    // alone, as a syllable can be unfinished.
    Effect::new(move |_| {
        let words = words.get();
        if let Some(field) = field.get() {
            if field.value().trim() != words {
                typed.set(!words.is_empty());
                field.set_value(&words);
            }
        }
    });
    on_cleanup(stop);
    view! {
        <div class="find" role="search">
            <Icon path=names::FIND/>
            <input type="text" node_ref=field aria-label="검색" placeholder="검색" maxlength="200"
                spellcheck="false" autocomplete="off"
                on:input=move |_| {
                    typed.set(!value().is_empty());
                    stop();
                    waiting.set_value(set_timeout_with_handle(search, PAUSE).ok());
                }
                on:keydown=move |event| match event.key().as_str() {
                    "Enter" if !event.is_composing() => search(),
                    "Escape" => {
                        // The page would close what is open.
                        event.stop_propagation();
                        if typed.get_untracked() {
                            clear();
                        } else if let Some(field) = field.get_untracked() {
                            let _ = field.blur();
                        }
                    }
                    _ => {}
                }/>
            <Show when=move || typed.get()>
                <button aria-label="지우기" on:click=move |_| clear()><Icon path=names::CLOSE/></button>
            </Show>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_of_one_field_widen_and_fields_narrow() {
        let owner = Owner::new();
        owner.set();
        let sought = Sought::new();
        assert!(!sought.any() && sought.has("team", std::iter::empty()));
        sought.press("team", "a");
        sought.press("team", "b");
        assert_eq!(sought.values("team").as_deref(), Some("a,b"));
        assert!(sought.has("team", ["b"].into_iter()));
        assert!(!sought.has("team", ["c"].into_iter()));
        assert!(!sought.has("team", std::iter::empty()));
        assert!(sought.has("severity", ["high"].into_iter()));
        sought.press("team", "a");
        sought.press("team", "b");
        assert!(!sought.any() && sought.values("team").is_none());
    }

    #[test]
    fn a_list_forgets_the_values_that_it_does_not_offer() {
        let owner = Owner::new();
        owner.set();
        let sought = Sought::new();
        sought.press("team", "a");
        sought.press("severity", "high");
        sought.keep(&[Field::severity("심각도")]);
        assert!(sought.values("team").is_none());
        assert_eq!(sought.values("severity").as_deref(), Some("high"));
    }
}
