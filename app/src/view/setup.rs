//! The settings: everything that a bundle says, as its texts, with what they
//! are for. It is the only page that changes them.

use std::collections::{BTreeMap, BTreeSet};

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;

use super::adding::{Adding, Connection};
use super::editor::Editor;
use super::making::Making;
use super::notices::Notifications;
use super::parts::{Icon, Live};
use super::search::{Choice, Field, Nothing, Search, Sign};
use super::Shared;
use crate::api::{self, Access, Bundle, Fault, Files, Notices, Resource, Revision, Setup};
use crate::names;
use crate::text::{number, time};
use crate::web::{Node, Stage, Web, STAGES};

/// Nodes that one column of the flow shows.
const FEW: usize = 4;
const NODE_HEIGHT: f64 = 28.0;
const MANIFEST: &str = "connector.yaml";
const CLASSIFIER: &str = "classifier.yaml";
const RULES: &str = "rules/";
const PLAYBOOKS: &str = "playbooks/";

/// A file of a bundle, and where to look in it.
#[derive(Clone, Debug, PartialEq)]
pub struct Place {
    pub connector: String,
    pub file: String,
    pub spot: Spot,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Spot {
    Top,
    /// Counted from 1.
    Line(usize),
    /// Where this key has this value.
    Value(&'static str, String),
}

/// A bundle as the server has it and as it was changed here.
#[derive(Clone, PartialEq)]
pub struct Draft {
    pub revision: Revision,
    pub stored: Files,
    pub files: Files,
}

impl Draft {
    pub fn changed(&self) -> bool {
        self.stored != self.files
    }
}

/// What the page keeps while another one is open.
#[derive(Clone, Copy)]
pub struct Settings {
    pub list: RwSignal<Stage>,
    pub chosen: RwSignal<Option<Node>>,
    /// `None` until the file of what was chosen is known.
    pub place: RwSignal<Option<Place>>,
    /// The bundles that were open, by connector.
    pub drafts: RwSignal<BTreeMap<String, Draft>>,
    /// Whether the changes are shown instead of the texts.
    pub review: RwSignal<bool>,
    /// Whether a connector is being added.
    pub adding: RwSignal<bool>,
    /// Whether that is one without a template.
    pub own: RwSignal<bool>,
    pub making: Making,
    /// Whether the notifications of this computer are shown.
    pub notices: RwSignal<bool>,
}

impl Settings {
    pub fn new() -> Self {
        Self {
            list: RwSignal::new(Stage::Connector),
            chosen: RwSignal::new(None),
            place: RwSignal::new(None),
            drafts: RwSignal::new(BTreeMap::new()),
            review: RwSignal::new(false),
            adding: RwSignal::new(false),
            own: RwSignal::new(false),
            making: Making::new(),
            notices: RwSignal::new(false),
        }
    }

    /// Opens the settings of one thing.
    pub fn choose(self, node: Node) {
        self.notices.set(false);
        self.adding.set(false);
        self.list.set(node.stage);
        self.place.set(None);
        self.chosen.set(Some(node));
    }

    /// A connector is gone: another one opens.
    pub fn forget(self, connector: &str) {
        self.drafts.update(|drafts| {
            drafts.remove(connector);
        });
        self.chosen.set(None);
        self.place.set(None);
    }

    pub fn clear(self) {
        self.notices.set(false);
        self.adding.set(false);
        self.own.set(false);
        self.making.clear();
        self.chosen.set(None);
        self.place.set(None);
        self.drafts.set(BTreeMap::new());
    }

    fn with<T>(self, of: impl Fn(&Draft) -> T) -> Option<T> {
        let connector = self
            .place
            .with(|place| place.as_ref().map(|one| one.connector.clone()))?;
        self.drafts.with(|drafts| drafts.get(&connector).map(&of))
    }

    /// Changes the texts of the bundle that is open.
    pub fn edit(self, change: impl FnOnce(&mut Files)) {
        let place = self.place.get_untracked();
        self.drafts.update(|drafts| {
            if let Some(draft) = place.and_then(|place| drafts.get_mut(&place.connector)) {
                change(&mut draft.files);
            }
        });
    }
}

/// The connector and the path of a file that has the connector in front.
fn split(file: &str) -> Option<(String, String)> {
    let (connector, path) = file.split_once('/')?;
    Some((connector.to_owned(), path.to_owned()))
}

/// Where the settings of a node are.
fn place(setup: &Setup, node: &Node) -> Option<Place> {
    let id = &node.id;
    let (found, key) = match node.stage {
        Stage::Connector => {
            let known = setup.connectors.iter().any(|one| one.id == *id);
            return known.then(|| Place {
                connector: id.clone(),
                file: MANIFEST.to_owned(),
                spot: Spot::Top,
            });
        }
        Stage::Kind => {
            let sender = setup.connectors.iter().find(|one| one.kinds.contains(id));
            let maker = setup
                .rules
                .iter()
                .find(|one| one.creates.as_ref() == Some(id));
            let sender = sender.map(|one| (one.id.clone(), CLASSIFIER.to_owned()));
            (sender.or_else(|| split(&maker?.file)), "kind")
        }
        Stage::Rule => {
            let rule = setup.rules.iter().find(|one| one.id == *id);
            (rule.and_then(|one| split(&one.file)), "id")
        }
        Stage::Playbook => {
            let playbook = setup.playbooks.iter().find(|one| one.name == *id);
            (playbook.and_then(|one| split(&one.file)), "name")
        }
    };
    let (connector, file) = found?;
    Some(Place {
        connector,
        file,
        spot: Spot::Value(key, id.clone()),
    })
}

/// A name and an icon.
pub fn called(shared: Shared, node: &Node) -> (String, &'static str) {
    match node.stage {
        Stage::Connector => shared.connector(&node.id),
        Stage::Kind => shared.kind(&node.id),
        Stage::Rule => (shared.rule(&node.id), names::RULE),
        Stage::Playbook => (shared.playbook(&node.id), names::PLAY),
    }
}

fn stage_name(stage: Stage) -> &'static str {
    match stage {
        Stage::Connector => "커넥터",
        Stage::Kind => "유형",
        Stage::Rule => "상관분석",
        Stage::Playbook => "플레이북",
    }
}

/// The order of the files is the one in which the server uses them.
pub fn file_order(path: &str) -> (usize, &str) {
    let at = match path {
        MANIFEST => 0,
        "normalize.yaml" => 1,
        CLASSIFIER => 2,
        _ if path.starts_with(RULES) => 3,
        _ if path.starts_with(PLAYBOOKS) => 4,
        "names.yaml" => 5,
        _ => 6,
    };
    (at, path)
}

pub fn file_name(path: &str) -> String {
    let own = |start| {
        let rest = path.strip_prefix(start)?;
        Some(rest.strip_suffix(".yaml").unwrap_or(rest))
    };
    match path {
        MANIFEST => "수신".to_owned(),
        "normalize.yaml" => "정규화".to_owned(),
        CLASSIFIER => "분류".to_owned(),
        "names.yaml" => "이름".to_owned(),
        "examples.yaml" => "예시".to_owned(),
        _ => match (own(RULES), own(PLAYBOOKS)) {
            (Some(name), _) => format!("상관분석 {name}"),
            (_, Some(name)) => format!("플레이북 {name}"),
            _ => path.to_owned(),
        },
    }
}

#[component]
pub fn Management() -> impl IntoView {
    let shared = expect_context::<Shared>();
    let settings = shared.settings;
    let setup = RwSignal::new(None::<Setup>);
    api::poll(
        || Some(Resource::Setup),
        move |now: Setup| {
            if setup.with_untracked(|before| before.as_ref() != Some(&now)) {
                setup.set(Some(now));
            }
        },
    );
    let setup = Memo::new(move |_| setup.get().unwrap_or_default());
    // Something is always open.
    Effect::new(move |_| {
        if settings.place.with(Option::is_some) {
            return;
        }
        setup.with(|setup| {
            let Some(first) = setup.connectors.first() else {
                return;
            };
            let chosen = settings.chosen.get();
            let found = chosen.and_then(|node| place(setup, &node));
            if found.is_none() {
                let first = Node::new(Stage::Connector, &first.id);
                settings.chosen.set(Some(first.clone()));
                settings.place.set(place(setup, &first));
            } else {
                settings.place.set(found);
            }
        });
    });
    // The bundle that is open, unless it was changed here.
    let wanted = Memo::new(move |_| {
        let place = settings.place.get()?;
        let revision = setup.with(|setup| {
            let one = setup
                .connectors
                .iter()
                .find(|one| one.id == place.connector)?;
            Some(one.revision.as_ref()?.number)
        })?;
        let known = settings.drafts.with(|drafts| {
            let draft = drafts.get(&place.connector)?;
            Some(draft.changed() || draft.revision.number >= revision)
        });
        (known != Some(true)).then_some((place.connector, revision))
    });
    Effect::new(move |_| {
        let Some((connector, _)) = wanted.get() else {
            return;
        };
        let resource = Resource::Bundle {
            connector: connector.clone(),
        };
        spawn_local(async move {
            let answer = api::read::<Bundle>(&resource).await;
            if let Err(problem) = answer {
                shared.problem.set(Some(problem));
                return;
            }
            let Ok(bundle) = answer else { return };
            settings.drafts.update(|drafts| {
                if !drafts.get(&connector).is_some_and(Draft::changed) {
                    let draft = Draft {
                        revision: bundle.revision,
                        stored: bundle.files.clone(),
                        files: bundle.files,
                    };
                    drafts.insert(connector, draft);
                }
            });
        });
    });
    let fields = Memo::new(move |_| fields(shared, &setup.get(), settings.list.get()));
    // What another list was narrowed by would have no sign here.
    Effect::new(move |_| fields.with(|fields| shared.in_setup.keep(fields)));
    let notices = RwSignal::new(None::<Notices>);
    Effect::new(move |_| {
        // The permission changes outside of the app.
        shared.tick.track();
        spawn_local(async move {
            let found = api::notices().await.ok();
            notices.try_set(found.filter(|one| one.permission != Access::None));
        });
    });
    let noticing = Memo::new(move |_| settings.notices.get() && notices.with(Option::is_some));
    let tab = move |stage: Stage| {
        view! {
            <button aria-pressed=move || (!noticing.get() && settings.list.get() == stage).to_string()
                on:click=move |_| {
                    settings.notices.set(false);
                    settings.adding.set(false);
                    settings.list.set(stage);
                }>{stage_name(stage)}</button>
        }
    };
    view! {
        <main class="page" id="setup" class:notices=move || noticing.get()>
            <header>
                <h1>"관리"</h1>
                <div class="pd">
                    {STAGES.map(tab).collect_view()}
                    <Show when=move || notices.with(Option::is_some)>
                        <button aria-pressed=move || noticing.get().to_string()
                            on:click=move |_| settings.notices.set(true)>"알림"</button>
                    </Show>
                </div>
                <Show when=move || !noticing.get()><Search sought=shared.in_setup fields/></Show>
                <Live/>
            </header>
            <Show when=move || noticing.get()><Notifications notices/></Show>
            <aside><Listed setup/></aside>
            <Show when=move || settings.adding.get() fallback=move || view! {
                <section class:look=move || settings.review.get()>
                    <Heading setup/>
                    <Flow setup/>
                    <Tabs setup/>
                    <Editor/>
                    <super::applying::Applying setup/>
                </section>
            }>
                <section class="adding"><Adding setup/></section>
            </Show>
        </main>
    }
}

const GROUPS: [(&str, &str); 3] = [
    ("agent", names::GROUPS[0]),
    ("external", names::GROUPS[1]),
    ("custom", names::GROUPS[2]),
];

fn fields(shared: Shared, setup: &Setup, list: Stage) -> Vec<Field> {
    let connectors = setup.connectors.iter().map(|one| {
        let (name, icon) = shared.connector(&one.id);
        Choice {
            id: one.id.clone(),
            name,
            sign: Sign::Icon(icon),
        }
    });
    if list == Stage::Connector {
        // The list has the connectors themselves.
        return vec![
            Field::of(
                "receiving",
                "수신",
                &[("yes", "수신 중"), ("no", "수신 끊김")],
            ),
            Field::of("group", "그룹", &GROUPS),
        ];
    }
    let mut fields = vec![Field {
        id: "connector",
        name: "커넥터",
        choices: connectors.collect(),
    }];
    if list == Stage::Playbook {
        let choices = [("person", "승인 후 실행"), ("automatic", "자동 실행")];
        fields.push(Field::of("start", "실행 방식", &choices));
    }
    fields
}

/// One row of the list on the left.
#[derive(Clone, PartialEq)]
struct Row {
    connector: String,
    node: Node,
    note: String,
    automatic: bool,
}

/// The rows of a list. What has no name says so, as only its id is shown.
fn listed(shared: Shared, setup: &Setup, list: Stage) -> Vec<Row> {
    let mut rows = unnamed(shared, setup, list);
    shared.names.with(|names| {
        let known = match list {
            Stage::Connector => &names.connectors,
            Stage::Kind => &names.kinds,
            Stage::Rule => &names.rules,
            Stage::Playbook => &names.playbooks,
        };
        for row in &mut rows {
            if !known.contains_key(&row.node.id) {
                row.note = format!("이름 없음, {}", row.note);
            }
        }
    });
    rows
}

fn unnamed(shared: Shared, setup: &Setup, list: Stage) -> Vec<Row> {
    let owner = |file: &str| {
        split(file)
            .map(|(connector, _)| connector)
            .unwrap_or_default()
    };
    let row = |connector: &str, id: &str, note: String| Row {
        connector: connector.to_owned(),
        node: Node::new(list, id),
        note,
        automatic: false,
    };
    match list {
        Stage::Connector => {
            let connectors = setup.connectors.iter();
            let note = |one: &api::Connected| match one.passed_over {
                true => "적용 안 된 파일".to_owned(),
                _ if one.assets => "자산 목록".to_owned(),
                _ => format!("유형 {}개", one.kinds.len()),
            };
            connectors
                .map(|one| row(&one.id, &one.id, note(one)))
                .collect()
        }
        Stage::Kind => {
            let read = |kind: &String| {
                let rules = setup.rules.iter().filter(|rule| rule.reads.contains(kind));
                match rules.count() {
                    0 => "상관분석 없음".to_owned(),
                    count => format!("상관분석 {count}개"),
                }
            };
            let sent = setup.connectors.iter().flat_map(|one| {
                let kinds = one.kinds.iter();
                kinds.map(|kind| row(&one.id, kind, read(kind)))
            });
            let made = setup.rules.iter().filter_map(|rule| {
                let kind = rule.creates.as_ref()?;
                Some(row(&owner(&rule.file), kind, "상관분석 결과".to_owned()))
            });
            sent.chain(made).collect()
        }
        Stage::Rule => {
            let rules = setup.rules.iter().map(|one| {
                let kinds = one.reads.iter().map(|kind| shared.kind(kind).0);
                let kinds: Vec<_> = kinds.collect();
                row(&owner(&one.file), &one.id, kinds.join(", "))
            });
            rules.collect()
        }
        Stage::Playbook => {
            let playbooks = setup.playbooks.iter().map(|one| {
                let note = match one.automatic {
                    Some(limit) => format!("자동 실행, 1시간 {limit}회"),
                    None => "승인 후 실행".to_owned(),
                };
                Row {
                    automatic: one.automatic.is_some(),
                    ..row(&owner(&one.file), &one.name, note)
                }
            });
            playbooks.collect()
        }
    }
}

/// A list with more rows than this has its connectors folded.
const LONG: usize = 20;

#[component]
fn Listed(setup: Memo<Setup>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let settings = shared.settings;
    let sought = shared.in_setup;
    // One for assets sends no events.
    let receiving = move |id: &str| {
        shared.overview.with(|all| {
            let one = all.as_ref()?.connectors.iter().find(|one| one.name == id)?;
            Some(if one.silent { "no" } else { "yes" })
        })
    };
    let group = move |id: &str| {
        setup.with(|setup| {
            let one = setup.connectors.iter().find(|one| one.id == id)?;
            Some(GROUPS[names::group(&one.group)].0)
        })
    };
    let rows = Memo::new(move |_| {
        let words = sought.words().unwrap_or_default().to_lowercase();
        let words: Vec<_> = words.split_whitespace().collect();
        let list = settings.list.get();
        let mut rows = setup.with(|setup| listed(shared, setup, list));
        rows.retain(|row| {
            let start = if row.automatic { "automatic" } else { "person" };
            let text = {
                let name = called(shared, &row.node).0;
                let connector = shared.connector(&row.connector).0;
                format!("{name} {} {} {connector}", row.node.id, row.note).to_lowercase()
            };
            sought.has("connector", [row.connector.as_str()].into_iter())
                && sought.has("start", [start].into_iter())
                && sought.has("receiving", receiving(&row.connector).into_iter())
                && sought.has("group", group(&row.connector).into_iter())
                && words.iter().all(|word| text.contains(word))
        });
        rows
    });
    // Connectors are in their groups, and the rest is below its connector.
    let groups = move || {
        let connectors = settings.list.get() == Stage::Connector;
        let mut groups: BTreeMap<(usize, String), Vec<Row>> = BTreeMap::new();
        setup.with(|setup| {
            for row in rows.get() {
                let at = setup
                    .connectors
                    .iter()
                    .position(|one| one.id == row.connector);
                let one = at.map(|at| &setup.connectors[at]);
                let group = names::group(one.map_or("", |one| &one.group));
                let key = if connectors {
                    (group, names::GROUPS[group].to_owned())
                } else {
                    (at.unwrap_or(usize::MAX), shared.connector(&row.connector).0)
                };
                groups.entry(key).or_default().push(row);
            }
        });
        groups
    };
    let line = move |row: Row| {
        let (name, icon) = called(shared, &row.node);
        let (node, connector) = (row.node.clone(), row.connector.clone());
        let pressed = move || {
            !settings.adding.get()
                && settings
                    .chosen
                    .with(|chosen| chosen.as_ref() == Some(&node))
                && settings
                    .place
                    .with(|place| place.as_ref().is_none_or(|one| one.connector == connector))
        };
        let connector = row.connector.clone();
        let edited = Memo::new(move |_| {
            let drafts = &settings.drafts;
            drafts.with(|drafts| drafts.get(&connector).is_some_and(Draft::changed))
        });
        let mark = row.node.stage == Stage::Connector;
        view! {
            <button class="fa as" aria-pressed=move || pressed().to_string()
                on:click=move |_| {
                    settings.adding.set(false);
                    let found = setup.with_untracked(|setup| place(setup, &row.node));
                    // A kind can be one of several connectors.
                    settings.place.set(found.map(|place| match row.node.stage {
                        Stage::Kind if place.connector != row.connector && place.file == CLASSIFIER => {
                            Place { connector: row.connector.clone(), ..place }
                        }
                        _ => place,
                    }));
                    settings.chosen.set(Some(row.node.clone()));
                }>
                <Icon path=icon/>
                <span>{name}<small>{row.note.clone()}</small></span>
                {move || (mark && edited.get()).then(|| view! { <em class="dt" title="수정 중"></em> })}
            </button>
        }
    };
    // A long list has only the connector open that is looked at, until a person
    // opens or closes one.
    let turned = RwSignal::new(BTreeMap::<String, bool>::new());
    let long = Memo::new(move |_| {
        settings.list.get() != Stage::Connector && !sought.any() && rows.with(Vec::len) > LONG
    });
    let section = move |name: String, rows: Vec<Row>| {
        let count = rows.len();
        if !long.get() {
            return view! { <h3>{name}</h3>{rows.into_iter().map(line).collect_view()} }.into_any();
        }
        let id = StoredValue::new(rows[0].connector.clone());
        let open = Memo::new(move |_| {
            let own = id.get_value();
            let turned = turned.with(|all| all.get(&own).copied());
            turned.unwrap_or_else(|| {
                let place = settings.place;
                place.with(|place| place.as_ref().is_some_and(|one| one.connector == own))
            })
        });
        let turn = move |_| {
            let now = !open.get_untracked();
            turned.update(|all| {
                all.insert(id.get_value(), now);
            });
        };
        let rows = StoredValue::new(rows);
        view! {
            <button class="fa rest" aria-expanded=move || open.get().to_string() on:click=turn>
                <Icon path=names::MORE/><span>{name}</span><small>{number(count as i64)}</small>
            </button>
            {move || open.get().then(|| view! { <div class="in">{rows.get_value().into_iter().map(line).collect_view()}</div> })}
        }
        .into_any()
    };
    view! {
        <Show when=move || settings.list.get() == Stage::Connector>
            <button class="fa as" aria-pressed=move || settings.adding.get().to_string()
                on:click=move |_| settings.adding.update(|adding| *adding = !*adding)><Icon path=names::ADD/><span>"커넥터 추가"</span></button>
        </Show>
        {move || groups().into_iter().map(|((_, name), rows)| section(name, rows)).collect_view()}
        <Show when=move || rows.with(Vec::is_empty)><Nothing narrowed=Signal::derive(move || sought.any()) clear=move || sought.clear()/></Show>
    }
}

/// What is open, and the revisions of its bundle.
#[component]
fn Heading(setup: Memo<Setup>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let settings = shared.settings;
    let title = Memo::new(move |_| {
        let node = settings.chosen.get()?;
        Some(called(shared, &node))
    });
    // Leads to all files of the bundle.
    let connector = Memo::new(move |_| {
        let place = settings.place.get()?;
        let own = settings.chosen.with(|node| {
            node.as_ref()
                .is_some_and(|node| node.stage == Stage::Connector)
        });
        (!own).then_some(place.connector)
    });
    // The connector, if it is what was chosen.
    let own = Memo::new(move |_| {
        let node = settings.chosen.get()?;
        let of = |setup: &Setup| {
            let mut all = setup.connectors.iter();
            all.find(|one| one.id == node.id).cloned()
        };
        (node.stage == Stage::Connector).then(|| setup.with(of))?
    });
    let revision = Memo::new(move |_| settings.with(|draft| draft.revision.clone()));
    let open = RwSignal::new(false);
    super::parts::close_outside(".rv", open);
    view! {
        <div class="hd">
            {move || title.get().map(|(name, icon)| view! { <Icon path=icon/><h2>{name}</h2> })}
            {move || connector.get().map(|id| {
                let name = shared.connector(&id).0;
                view! { <button class="u" on:click=move |_| settings.choose(Node::new(Stage::Connector, id.clone()))>{name}</button> }
            })}
            <Connection one=own/>
            {move || revision.get().map(|revision| view! {
                <div class="rv">
                    <button aria-expanded=move || open.get().to_string() on:click=move |_| open.update(|open| *open = !*open)>
                        <Icon path=names::PAST/>"적용 기록 "<small>{time(revision.at)}</small>
                    </button>
                    <Show when=move || open.get()><Revisions open/></Show>
                </div>
            })}
        </div>
    }
}

/// Earlier bundles. One that is chosen becomes a change of the one in use.
#[component]
fn Revisions(open: RwSignal<bool>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let settings = shared.settings;
    let all = RwSignal::new(None::<Vec<Revision>>);
    // The revision that would replace what was changed here.
    let sure = RwSignal::new(None::<i64>);
    let connector = settings
        .place
        .with_untracked(|place| place.as_ref().map(|one| one.connector.clone()))
        .unwrap_or_default();
    let resource = Resource::Revisions {
        connector: connector.clone(),
    };
    api::poll(
        move || Some(resource.clone()),
        move |now: Vec<Revision>| all.set(Some(now)),
    );
    let current = settings.with(|draft| draft.revision.number);
    let take = move |number: i64| {
        let changed = settings.with(Draft::changed) == Some(true);
        if changed && sure.get_untracked() != Some(number) {
            sure.set(Some(number));
            return;
        }
        let connector = connector.clone();
        spawn_local(async move {
            let resource = Resource::Revision {
                connector: connector.clone(),
                number,
            };
            match api::read::<Bundle>(&resource).await {
                Ok(bundle) => {
                    settings.drafts.update(|drafts| {
                        if let Some(draft) = drafts.get_mut(&connector) {
                            draft.files = bundle.files;
                        }
                    });
                    open.set(false);
                }
                Err(problem) => shared.problem.set(Some(problem)),
            }
        });
    };
    let row = move |one: Revision| {
        let take = take.clone();
        let number = one.number;
        let files: Vec<_> = one.changed.iter().map(|path| file_name(path)).collect();
        let origin = match one.origin.as_str() {
            "files" => "파일".to_owned(),
            origin => names::who(origin, one.name.as_deref()),
        };
        view! {
            <button class="fa" aria-pressed=(current == Some(number)).to_string() on:click=move |_| take(number)>
                {move || if sure.get() == Some(number) {
                    view! { <span class="bad">"수정한 내용 버리고 열기"</span> }.into_any()
                } else {
                    view! { <span>{files.join(", ")}</span> }.into_any()
                }}
                <small>{origin}", "{time(one.at)}</small>
                {one.note.map(|note| view! { <q>{note}</q> })}
            </button>
        }
    };
    view! {
        <div class="pop">
            {move || all.get().map(|all| all.into_iter().map(row.clone()).collect_view())}
        </div>
    }
}

/// What is before and after the open thing.
#[component]
fn Flow(setup: Memo<Setup>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let settings = shared.settings;
    let web = Memo::new(move |_| {
        let node = settings.chosen.get();
        let web = node.map(|node| setup.with(|setup| Web::around(setup, &node)));
        web.unwrap_or_default()
    });
    let shown = move |web: &Web, stage: Stage| {
        let chosen = settings.chosen.get();
        let mut nodes: Vec<_> = web.of(stage).cloned().collect();
        nodes.sort_by_key(|node| Some(node) != chosen.as_ref());
        let left = if nodes.len() > FEW {
            nodes.len() - (FEW - 1)
        } else {
            0
        };
        nodes.truncate(nodes.len() - left);
        (nodes, left)
    };
    let columns = Memo::new(move |_| web.with(|web| STAGES.map(|stage| shown(web, stage))));
    let rows = |(nodes, left): &(Vec<Node>, usize)| nodes.len() + usize::from(*left > 0);
    // From the right end of one column to the left end of the next, in a
    // drawing that is 100 wide. A line that skips a column goes below it.
    let lines = move || {
        columns.with(|columns| {
            let spot = |node: &Node| {
                let (nodes, left) = &columns[node.stage as usize];
                let at = nodes.iter().position(|one| one == node);
                // One that is not shown is behind the line for the rest.
                let at = at.or_else(|| (*left > 0).then_some(nodes.len()))?;
                Some((
                    node.stage as usize as f64 * 27.0,
                    (at as f64 + 0.5) * NODE_HEIGHT,
                ))
            };
            let paths: BTreeSet<_> = web.with(|web| {
                let links = web.links.iter().filter_map(|(from, to)| {
                    let ((x1, y1), (x2, y2)) = (spot(from)?, spot(to)?);
                    let x1 = x1 + 19.0;
                    if to.stage as usize - from.stage as usize == 2 {
                        let skipped = &columns[from.stage as usize + 1];
                        let low = (rows(skipped) as f64 + 0.5) * NODE_HEIGHT;
                        let (left, right) = (x1 + 8.0, x2 - 8.0);
                        let (out, back) = (x1 + 4.0, x2 - 4.0);
                        return Some(format!(
                            "M{x1} {y1}C{out} {y1} {out} {low} {left} {low}H{right}C{back} {low} {back} {y2} {x2} {y2}"
                        ));
                    }
                    let middle = f64::midpoint(x1, x2);
                    Some(format!("M{x1} {y1}C{middle} {y1} {middle} {y2} {x2} {y2}"))
                });
                links.collect()
            });
            paths
                .into_iter()
                .map(|path| view! { <path d=path/> })
                .collect_view()
        })
    };
    let tall = Memo::new(move |_| {
        columns.with(|columns| {
            let skips = |(from, to): &(Node, Node)| {
                let (from, to) = (from.stage as usize, to.stage as usize);
                (to - from == 2).then(|| rows(&columns[from + 1]) + 1)
            };
            let lanes = web.with(|web| web.links.iter().filter_map(skips).max());
            let most = columns.iter().map(rows).chain(lanes).max();
            most.unwrap_or(0).max(1) as f64 * NODE_HEIGHT
        })
    });
    let column = move |at: usize| {
        let stage = STAGES[at];
        let node = move |node: Node| {
            let (name, icon) = called(shared, &node);
            let own = settings
                .chosen
                .with_untracked(|chosen| chosen.as_ref() == Some(&node));
            let goes_on = web.with(|web| web.links.iter().any(|(from, _)| *from == node));
            view! {
                <button class:on=own class:go=goes_on on:click=move |_| settings.choose(node.clone())>
                    <Icon path=icon/><span>{name}</span>
                </button>
            }
        };
        view! {
            <div>
                <h3>{stage_name(stage)}</h3>
                {move || {
                    let (nodes, left) = columns.with(|columns| columns[at].clone());
                    view! {
                        {nodes.into_iter().map(node).collect_view()}
                        {(left > 0).then(|| view! {
                            <button class="u" on:click=move |_| settings.list.set(stage)>{format!("그 외 {left}개")}</button>
                        })}
                    }
                }}
            </div>
        }
    };
    view! {
        <div class="web">
            <svg viewBox=move || format!("0 0 100 {}", tall.get()) style:height=move || format!("{}px", tall.get())
                preserveAspectRatio="none" aria-hidden="true">{lines}</svg>
            {(0..STAGES.len()).map(column).collect_view()}
        </div>
    }
}

/// The files of the bundle that is open: all of them for the connector, and
/// only its own for anything else. What was changed is never hidden.
#[component]
fn Tabs(setup: Memo<Setup>) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let settings = shared.settings;
    let open = Memo::new(move |_| {
        let place = settings.place.get();
        place.map(|place| place.file).unwrap_or_default()
    });
    // `None` for all files.
    let own = Memo::new(move |_| {
        let node = settings.chosen.get()?;
        (node.stage != Stage::Connector).then(|| {
            let place = setup.with(|setup| place(setup, &node));
            place.map(|place| place.file).unwrap_or_default()
        })
    });
    let files = Memo::new(move |_| {
        let (open, own) = (open.get(), own.get());
        let of = |draft: &Draft| {
            let shown = |path: &&String| {
                own.as_ref().is_none_or(|own| {
                    [own, &open].contains(path) || draft.stored.get(*path) != draft.files.get(*path)
                })
            };
            let mut paths: Vec<_> = draft.files.keys().filter(shown).cloned().collect();
            paths.sort_by(|a, b| file_order(a).cmp(&file_order(b)));
            let changed = |path: &String| draft.stored.get(path) != draft.files.get(path);
            let paths = paths.into_iter().map(|path| (changed(&path), path));
            paths.collect::<Vec<_>>()
        };
        settings.with(of).unwrap_or_default()
    });
    let faulty = move |path: &str| {
        shared.checked.with(|checked| {
            let checked = checked
                .as_ref()
                .filter(|one| settings.with(|draft| draft.files == one.files) == Some(true));
            checked.is_some_and(|one| {
                let mut problems = one.check.problems.iter();
                problems.any(|fault| fault.file.as_deref() == Some(path))
            })
        })
    };
    let go = move |file: String| {
        settings.place.update(|place| {
            if let Some(place) = place {
                (place.file, place.spot) = (file, Spot::Top);
            }
        });
    };
    let tab = move |(changed, path): (bool, String)| {
        let own = path.starts_with(RULES) || path.starts_with(PLAYBOOKS);
        let (here, bad, title, gone) = (path.clone(), path.clone(), path.clone(), path.clone());
        view! {
            <span class="tb" class:bad=move || faulty(&bad) aria-current=move || (open.get() == here).then_some("true")>
                <button title=title on:click={ let path = path.clone(); move |_| go(path.clone()) }>
                    {file_name(&path)}{changed.then(|| view! { <em class="dt" title="수정함"></em> })}
                </button>
                {own.then(|| view! {
                    <button class="dl" aria-label=format!("{} 삭제", file_name(&path)) on:click=move |_| {
                        settings.edit(|files| { files.remove(&gone); });
                        if open.get_untracked() != gone {
                            return;
                        }
                        let connector = settings.place.with_untracked(|place| {
                            place.as_ref().map(|place| place.connector.clone())
                        });
                        if let Some(connector) = connector {
                            settings.choose(Node::new(Stage::Connector, connector));
                        }
                    }><Icon path=names::CLOSE/></button>
                })}
            </span>
        }
    };
    view! {
        <div class="tbs">
            <div>{move || files.get().into_iter().map(tab).collect_view()}</div>
            <Show when=move || own.get().is_none()><Add setup go=Callback::new(go)/></Show>
        </div>
    }
}

/// Whether the server takes a file with this name.
fn is_file_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.starts_with(['.', '-'])
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

/// A new rule to start from. It can be used as it is.
fn new_rule(connector: &str, name: &str, kind: &str) -> String {
    let made = name.replace(['-', '.'], "_");
    format!(
        "rules:\n  - id: {connector}-{name}\n    events:\n      \
         - {{ as: event, kind: {kind}, count: {{ gte: 3 }}, span: 10m }}\n    relate:\n      \
         - {{ same: src_ip, of: [event] }}\n    \
         emit: {{ kind: {made}, entity: event, keep: [src_ip] }}\n"
    )
}

fn new_playbook(connector: &str, name: &str, when: &str) -> String {
    format!(
        "name: {connector}-{name}\nwhen:\n  {when}\nsteps:\n  - manual: 담당자에게 확인\n\
         verify: {{ quiet_for: 1h }}\n"
    )
}

/// Adds a file for a rule or a playbook.
#[component]
fn Add(setup: Memo<Setup>, go: Callback<String>) -> impl IntoView {
    let settings = expect_context::<Shared>().settings;
    let open = RwSignal::new(false);
    let name = RwSignal::new(String::new());
    super::parts::close_outside(".ad", open);
    let field = NodeRef::<leptos::html::Input>::new();
    Effect::new(move |_| {
        if let Some(field) = field.get() {
            let _ = field.focus();
        }
    });
    let events = move || {
        let place = settings.place.get();
        place.is_some_and(|place| {
            setup.with(|setup| {
                let mut connectors = setup.connectors.iter();
                connectors.any(|one| one.id == place.connector && !one.assets)
            })
        })
    };
    let path = move |start: &str| {
        let name = name.get();
        let path = format!("{start}{name}.yaml");
        let is_new = settings.with(|draft| !draft.files.contains_key(&path)) == Some(true);
        (is_file_name(&name) && is_new).then_some(path)
    };
    let add = move |start: &'static str| {
        let (Some(path), Some(place)) = (path(start), settings.place.get_untracked()) else {
            return;
        };
        let (connector, name) = (place.connector, name.get_untracked());
        let text = setup.with_untracked(|setup| {
            let own = setup.connectors.iter().find(|one| one.id == connector);
            let kind = own.and_then(|one| one.kinds.first());
            let kind = kind.map_or("kind", String::as_str);
            if start == RULES {
                return new_rule(&connector, &name, kind);
            }
            let mut rules = setup.rules.iter();
            let rule = rules.find(|one| split(&one.file).is_some_and(|(own, _)| own == connector));
            let when = match rule {
                Some(rule) => format!("rules: {{ any: [{}] }}", rule.id),
                None => format!("kinds: {{ any: [{kind}] }}"),
            };
            new_playbook(&connector, &name, &when)
        });
        settings.edit(|files| {
            files.insert(path.clone(), text);
        });
        open.set(false);
        go.run(path);
    };
    let one = move |start: &'static str, label: &'static str| {
        view! {
            <button class="b" disabled=move || path(start).is_none() on:click=move |_| add(start)>{label}</button>
        }
    };
    view! {
        <Show when=events>
            <div class="ad">
                <button aria-label="파일 추가" aria-expanded=move || open.get().to_string()
                    on:click=move |_| { name.set(String::new()); open.update(|open| *open = !*open); }><Icon path=names::ADD/></button>
                <Show when=move || open.get()>
                    <div class="pop">
                        <input type="text" node_ref=field aria-label="파일 이름" placeholder="파일 이름(영문)" maxlength="64" spellcheck="false"
                            autocomplete="off" prop:value=name on:input=move |event| name.set(event_target_value(&event))/>
                        {one(RULES, "상관분석 추가")}{one(PLAYBOOKS, "플레이북 추가")}
                    </div>
                </Show>
            </div>
        </Show>
    }
}

/// Where a problem or a warning is. Pressing it opens the file there.
#[component]
pub fn Trouble(fault: Fault, connector: String) -> impl IntoView {
    let settings = expect_context::<Shared>().settings;
    let place = fault.file.clone().map(|file| Place {
        connector: fault.connector.clone().unwrap_or(connector),
        file,
        spot: fault.line.map_or(Spot::Top, Spot::Line),
    });
    let name = fault.file.as_deref().map(file_name).unwrap_or_default();
    let line = fault.line.map(|line| format!(" {line}행"));
    let known = place.clone();
    view! {
        <button class="tu" disabled=known.is_none() on:click=move |_| {
            if let Some(place) = place.clone() {
                // The same place again is a place to go to.
                settings.place.set(None);
                settings.place.set(Some(place));
            }
        }><b>{name}{line}</b><span>{fault.reason}</span></button>
    }
}

/// Closes what is open with Escape.
pub fn on_escape(close: impl Fn() + Send + Sync + 'static) {
    let pressed = window_event_listener(ev::keydown, move |event| {
        if event.key() == "Escape" {
            close();
        }
    });
    on_cleanup(move || pressed.remove());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_leads_to_its_file() {
        let setup: Setup = serde_json::from_str(
            r#"{"connectors":[{"id":"a","group":"external","assets":false,"kinds":["scan"],"revision":null,"passed_over":false}],
            "rules":[{"id":"r","file":"a/rules/x.yaml","reads":["scan"],"creates":"found"}],
            "playbooks":[{"name":"p","file":"a/playbooks/y.yaml","rules":["r"],"kinds":[],"automatic":null}],
            "names":{"connectors":{},"kinds":{},"rules":{}},"warnings":[]}"#,
        )
        .unwrap();
        let file = |stage, id| place(&setup, &Node::new(stage, id)).map(|one| one.file);
        assert_eq!(file(Stage::Connector, "a").as_deref(), Some(MANIFEST));
        assert_eq!(file(Stage::Kind, "scan").as_deref(), Some(CLASSIFIER));
        assert_eq!(file(Stage::Kind, "found").as_deref(), Some("rules/x.yaml"));
        assert_eq!(file(Stage::Rule, "r").as_deref(), Some("rules/x.yaml"));
        assert_eq!(
            file(Stage::Playbook, "p").as_deref(),
            Some("playbooks/y.yaml")
        );
        assert_eq!(file(Stage::Rule, "other"), None);
    }

    #[test]
    fn files_have_the_order_in_which_they_are_used() {
        let mut files = [
            "examples.yaml",
            "playbooks/a.yaml",
            "rules/b.yaml",
            "names.yaml",
            "classifier.yaml",
            "connector.yaml",
            "rules/a.yaml",
        ];
        files.sort_by_key(|path| file_order(path));
        assert_eq!(
            files[..3],
            ["connector.yaml", "classifier.yaml", "rules/a.yaml"]
        );
        assert_eq!(files[6], "examples.yaml");
        assert_eq!(file_name("rules/a.yaml"), "상관분석 a");
        assert!(is_file_name("a-1.b") && !is_file_name("../a") && !is_file_name(".a"));
        assert!(!is_file_name("") && !is_file_name("가"));
    }
}
