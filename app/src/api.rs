//! What the server answers, and how a screen asks for it. The window makes
//! the requests, so no address or token gets here.

use std::collections::BTreeMap;

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(catch, js_namespace = ["window", "__TAURI__", "core"], js_name = invoke)]
    async fn invoke(command: &str, arguments: JsValue) -> Result<JsValue, JsValue>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    NotConnected,
    Address,
    Unreachable,
    Token,
    OldServer,
    OldApp,
    Keychain,
    Failed,
}

impl Problem {
    pub fn text(self) -> &'static str {
        match self {
            Self::NotConnected => "연결된 서버 없음",
            Self::Address => "https 주소 필요",
            Self::Unreachable => "서버 응답 없음",
            Self::Token => "토큰 확인 필요",
            Self::OldServer => "서버 업데이트 필요",
            Self::OldApp => "앱 업데이트 필요",
            Self::Keychain => "키체인에 저장하지 못함",
            Self::Failed => "서버 오류",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Period {
    Hour,
    Day,
    Week,
}

#[derive(Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "of")]
pub enum Resource {
    Overview {
        period: Period,
    },
    Events {
        connector: Option<String>,
        /// Empty for events without a kind.
        kind: Option<String>,
        before: Option<i64>,
        limit: u32,
    },
    Findings {
        before: Option<i64>,
        limit: u32,
    },
    Finding {
        number: i64,
    },
}

#[derive(Clone, Default, PartialEq, Deserialize)]
pub struct Overview {
    pub since: i64,
    pub now: i64,
    pub bar_width: i64,
    pub connectors: Vec<Connector>,
    pub flows: Vec<Flow>,
    pub rules: Vec<Rule>,
    /// A server without them is shown with ids.
    #[serde(default)]
    pub names: Labels,
}

#[derive(Clone, Default, PartialEq, Deserialize)]
pub struct Labels {
    pub connectors: BTreeMap<String, Label>,
    pub kinds: BTreeMap<String, Label>,
    pub rules: BTreeMap<String, Label>,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Label {
    pub name: String,
    pub icon: Option<String>,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Connector {
    pub name: String,
    pub version: Option<String>,
    pub group: String,
    pub kinds: Vec<String>,
    pub quarantined: i64,
    pub last_received_at: Option<i64>,
    pub silent: bool,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Flow {
    pub connector: String,
    pub kind: Option<String>,
    pub events: i64,
    pub bars: Vec<i64>,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Rule {
    pub name: String,
    pub reads: Vec<String>,
    pub creates: String,
    pub findings: i64,
    pub bars: Vec<i64>,
    pub waiting: i64,
    pub skipped: Option<String>,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Numbered {
    pub seq: i64,
    pub event: Event,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Event {
    pub id: String,
    pub connector: String,
    pub occurred_at: i64,
    pub severity: String,
    pub class: Option<Class>,
    pub subject: BTreeMap<String, Option<String>>,
    pub values: BTreeMap<String, serde_json::Value>,
}

impl Event {
    /// The fields of the subject that the event has.
    pub fn subject(&self, field: &str) -> Option<&str> {
        self.subject.get(field)?.as_deref()
    }

    pub fn kind(&self) -> &str {
        self.class.as_ref().map_or("", |class| &class.kind)
    }
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Class {
    pub kind: String,
    pub techniques: Vec<String>,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct Finding {
    pub number: i64,
    pub rule: String,
    pub entity: String,
    pub first_at: i64,
    pub last_at: i64,
    pub merged_into: Option<i64>,
    pub event_count: i64,
}

#[derive(Clone, PartialEq, Deserialize)]
pub struct FindingEvents {
    pub finding: Finding,
    pub events: Vec<Numbered>,
}

#[derive(Clone, Deserialize)]
pub struct Known {
    pub address: Option<String>,
    pub connected: bool,
}

async fn call(command: &str, arguments: &impl Serialize) -> Result<JsValue, Problem> {
    let text = serde_json::to_string(arguments).map_err(|_| Problem::Failed)?;
    let arguments = js_sys::JSON::parse(&text).map_err(|_| Problem::Failed)?;
    invoke(command, arguments).await.map_err(|problem| {
        let name = problem.as_string().unwrap_or_default();
        serde_json::from_value(name.into()).unwrap_or(Problem::Failed)
    })
}

pub async fn read<T: DeserializeOwned>(resource: &Resource) -> Result<T, Problem> {
    #[derive(Serialize)]
    struct Read<'a> {
        resource: &'a Resource,
    }
    let text = call("read", &Read { resource }).await?;
    let text = text.as_string().ok_or(Problem::Failed)?;
    serde_json::from_str(&text).map_err(|_| Problem::Failed)
}

pub async fn known() -> Result<Known, Problem> {
    let answer = call("known", &()).await?;
    let text = js_sys::JSON::stringify(&answer).map_err(|_| Problem::Failed)?;
    serde_json::from_str(&String::from(text)).map_err(|_| Problem::Failed)
}

pub async fn connect(address: String, token: String) -> Result<(), Problem> {
    #[derive(Serialize)]
    struct Connect {
        address: String,
        token: String,
    }
    call("connect", &Connect { address, token })
        .await
        .map(|_| ())
}

pub async fn disconnect() -> Result<(), Problem> {
    call("disconnect", &()).await.map(|_| ())
}

/// Asks when the question changes and with every tick. An answer to an earlier
/// question is dropped, and a slow server gets one request at a time.
pub fn poll<T: DeserializeOwned + 'static>(
    ask: impl Fn() -> Option<Resource> + Send + Sync + 'static,
    apply: impl Fn(T) + Copy + 'static,
) {
    let shared = expect_context::<crate::view::Shared>();
    let ask = Memo::new(move |_| ask());
    let waiting = StoredValue::new(None::<Resource>);
    Effect::new(move |_| {
        shared.tick.track();
        let Some(resource) = ask.get() else { return };
        if waiting.with_value(|one| one.as_ref() == Some(&resource)) {
            return;
        }
        waiting.set_value(Some(resource.clone()));
        spawn_local(async move {
            let answer = read::<T>(&resource).await;
            // The screen can be closed, or show something else by now.
            if ask.try_get_untracked().flatten().as_ref() != Some(&resource) {
                return;
            }
            waiting.set_value(None);
            shared.problem.set(answer.as_ref().err().copied());
            if let Ok(answer) = answer {
                apply(answer);
            }
        });
    });
}
