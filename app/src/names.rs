//! What connectors, kinds and rules are called on the screen. The names come
//! from the connector bundles, over the server. Without one, the id is shown.

use crate::api::{AssetKind, Label, Labels, RunState, State, StepState, Verdict};

pub const DOTS: &str = "M5 12h.01M12 12h.01M19 12h.01";
pub const FLOW: &str = "M4 6c8 0 8 6 16 6M4 18c8 0 8-6 16-6M4 12h16";
pub const CASE: &str = "M12 3 21 19H3zM12 10v4M12 16.6v.1";
pub const LIST: &str = "M4 6h16M4 12h16M4 18h10";
pub const BACK: &str = "M14 6l-6 6 6 6";
pub const MORE: &str = "M9 6l6 6-6 6";
pub const ADD: &str = "M12 5v14M5 12h14";
pub const PAST: &str = "M4 5v5h5M4.5 10a8 8 0 1 1-.4 4M12 8v4.5l3 2";
pub const PLAY: &str = "M7 4.5v15l12-7.5z";
pub const SLIDERS: &str = "M4 7h9M19 7h1M16 4.5a2.5 2.5 0 1 0 0 5a2.5 2.5 0 0 0 0-5M4 17h1M11 17h9M8 14.5a2.5 2.5 0 1 0 0 5a2.5 2.5 0 0 0 0-5";
pub const CLOSE: &str = "M6 6l12 12M18 6 6 18";
pub const FIND: &str = "M10.5 4a6.5 6.5 0 1 0 0 13a6.5 6.5 0 0 0 0-13M15.5 15.5 20 20";
pub const NARROWED: &str = "M4 6h16M7 12h10M10 18h4";
pub const WIDEN: &str = "M8 8l-4 4 4 4M16 8l4 4-4 4M4 12h16";
pub const NARROW: &str = "M3 12h6M6 9l3 3-3 3M21 12h-6M18 9l-3 3 3 3";
pub const OFFLINE: &str = "M3.5 9.5c5-4.5 12-4.5 17 0M7 13c3-2.5 7-2.5 10 0M12 17.5v.1M4.5 4l15 16";

/// Several things that come together: what correlation does.
pub const RULE: &str = "M3.5 6h3.5c5 0 3.5 6 8.5 6M3.5 18h3.5c5 0 3.5-6 8.5-6M18 9.5a2.5 2.5 0 1 0 0 5a2.5 2.5 0 0 0 0-5";

/// Three things that are linked.
pub const ASSETS: &str = "M12 3a2.6 2.6 0 1 0 0 5.2a2.6 2.6 0 0 0 0-5.2M5.6 15.4a2.6 2.6 0 1 0 0 5.2a2.6 2.6 0 0 0 0-5.2M18.4 15.4a2.6 2.6 0 1 0 0 5.2a2.6 2.6 0 0 0 0-5.2M10.8 7.9 6.9 15.6M13.2 7.9l3.9 7.7M8.2 18h7.6";

const TOOL: &str = "M4 5h16v14H4zM8 10l2.5 2.5L8 15M13 15h3.5";
const FILE: &str = "M6 3h8l4 4v14H6zM14 3v4h4M9 13h6M9 17h4";
const GLOBE: &str = "M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18M3 12h18M12 3c5 5 5 13 0 18c-5-5-5-13 0-18";
const WALL: &str = "M4 5h16v14H4zM4 9.7h16M4 14.3h16M10 5v4.7M15 9.7v4.6M9 14.3V19";
const KEY: &str = "M8 11a4 4 0 1 0 0 8a4 4 0 0 0 0-8M11 12.2 19.5 4M16 7.5l3 3";
const BOT: &str = "M5 9h14v10H5zM12 5v4M9 13.5v1M15 13.5v1";
pub const USER: &str = "M12 4a4 4 0 1 0 0 8a4 4 0 0 0 0-8M4.5 20c1-4.5 14-4.5 15 0";
const HOST: &str = "M4 5h16v10H4zM9 20h6M12 15v5";
const BELL: &str = "M6 16v-5a6 6 0 0 1 12 0v5l1.5 2h-15zM10 20.5h4";
pub const EYE: &str = "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12zM12 9.5a2.5 2.5 0 1 0 0 5a2.5 2.5 0 0 0 0-5";
pub const DISK: &str =
    "M4 6.5c0-3.3 16-3.3 16 0s-16 3.3-16 0v11c0 3.3 16 3.3 16 0v-11M4 12c0 3.3 16 3.3 16 0";
pub const DOWN: &str = "M12 4v11M7.5 10.5L12 15l4.5-4.5M5 20h14";
pub const CLOCK: &str = "M12 4a8 8 0 1 0 0 16a8 8 0 0 0 0-16M12 8v4.5l3 2";
/// Work that stopped.
pub const STOPPED: &str = "M12 4a8 8 0 1 0 0 16a8 8 0 0 0 0-16M10 9.2v5.6M14 9.2v5.6";
pub const CHECK: &str = "M5 12.5l4.5 4.5L19 7.5";
const BAN: &str = "M12 4a8 8 0 1 0 0 16a8 8 0 0 0 0-16M6.4 6.4l11.2 11.2";
/// Something without an icon of its own.
const PLAIN: &str = "M12 7a5 5 0 1 0 0 10a5 5 0 0 0 0-10";
const ALERT: &str = "M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18M12 7v6M12 16v.1";
pub const LINK: &str = "M9 15l6-6M8 11l-2 2a4 4 0 0 0 5.5 5.5l2-2M16 13l2-2a4 4 0 0 0-5.5-5.5l-2 2";
const CHAT: &str = "M4 5h16v11h-9l-4 4v-4H4z";

pub const UNCLASSIFIED: &str = "분류 안 됨";
pub const GROUPS: [&str; 3] = ["에이전트 기록", "외부 기록", "사용자 정의"];

/// The icons that a bundle can name.
fn icon(name: &str) -> &'static str {
    match name {
        "alert" => ALERT,
        "ban" => BAN,
        "bell" => BELL,
        "bot" => BOT,
        "case" => CASE,
        "chat" => CHAT,
        "check" => CHECK,
        "cross" => CLOSE,
        "eye" => EYE,
        "file" => FILE,
        "globe" => GLOBE,
        "host" => HOST,
        "key" => KEY,
        "tool" => TOOL,
        "user" => USER,
        "wall" => WALL,
        _ => PLAIN,
    }
}

/// A name and an icon, or the id.
pub fn shown(label: Option<&Label>, id: &str) -> (String, &'static str) {
    match label {
        Some(label) => (
            label.name.clone(),
            icon(label.icon.as_deref().unwrap_or_default()),
        ),
        None => (id.to_owned(), PLAIN),
    }
}

impl Labels {
    /// A name and an icon.
    pub fn connector(&self, id: &str) -> (String, &'static str) {
        shown(self.connectors.get(id), id)
    }

    /// A name and an icon.
    pub fn kind(&self, id: &str) -> (String, &'static str) {
        if id.is_empty() {
            return (UNCLASSIFIED.to_owned(), DOTS);
        }
        shown(self.kinds.get(id), id)
    }

    pub fn rule(&self, id: &str) -> String {
        shown(self.rules.get(id), id).0
    }

    pub fn playbook(&self, id: &str) -> String {
        shown(self.playbooks.get(id), id).0
    }

    /// A name and an icon.
    pub fn action(&self, id: &str) -> (String, &'static str) {
        shown(self.actions.get(id), id)
    }
}

pub fn group(id: &str) -> usize {
    match id {
        "agent" => 0,
        "external" => 1,
        _ => 2,
    }
}

/// What stopped on the server, in a few words.
pub fn stalled(work: &[String]) -> Option<String> {
    let name = match work.first()?.as_str() {
        "normalization" => "정규화",
        "correlation" => "상관분석",
        "playbooks" => "플레이북",
        "retention" => "기록 정리",
        "alerts" => "알림",
        _ => "서버 처리",
    };
    Some(match work.len() - 1 {
        0 => format!("{name} 멈춤"),
        others => format!("{name} 외 {others}개 멈춤"),
    })
}

/// The fields of a subject, in the order in which one acts on the next.
pub const SUBJECTS: [(&str, &str, &str); 6] = [
    ("src_ip", "출발지", GLOBE),
    ("user", "계정", USER),
    ("run", "에이전트 실행", BOT),
    ("process", "프로세스", TOOL),
    ("host", "장비", HOST),
    ("dst_ip", "도착지", GLOBE),
];

/// The other fields that the shipped connectors have in common with others.
const FIELDS: [(&str, &str); 15] = [
    ("action", "동작"),
    ("agent", "수집한 장비"),
    ("call", "호출 ID"),
    ("dst_port", "도착지 포트"),
    ("layer", "판정한 단계"),
    ("message", "내용"),
    ("model", "모델"),
    ("operation", "작업"),
    ("path", "경로"),
    ("rule_id", "소스의 규칙 번호"),
    ("status", "결과"),
    ("subject", "요청한 내용"),
    ("tool", "도구"),
    ("url", "URL"),
    ("verdict", "정책 판정"),
];

/// What a field of an event is called, or its id.
pub fn field(id: &str) -> &str {
    let one = FIELDS.iter().find(|one| one.0 == id);
    one.map_or(id, |one| one.1)
}

/// The states with their names, and the class of their mark in the styles.
pub const STATES: [(State, &str, &str); 3] = [
    (State::Waiting, "대기", "w"),
    (State::Running, "실행 중", "r"),
    (State::Resolved, "해결", "d"),
];

pub const VERDICTS: [(Verdict, &str); 3] = [
    (Verdict::TruePositive, "정탐"),
    (Verdict::FalsePositive, "오탐"),
    (Verdict::Undecided, "판단 보류"),
];

/// A name and a class.
pub fn state(state: State) -> (&'static str, &'static str) {
    let one = STATES.iter().find(|one| one.0 == state);
    one.map_or(("", ""), |one| (one.1, one.2))
}

/// The kinds of assets with their names and icons.
pub const KINDS: [(AssetKind, &str, &str); 3] = [
    (AssetKind::Host, "장비", HOST),
    (AssetKind::User, "계정", USER),
    (AssetKind::Agent, "에이전트", BOT),
];

/// A name and an icon.
pub fn kind(kind: AssetKind) -> (&'static str, &'static str) {
    let one = KINDS.iter().find(|one| one.0 == kind);
    one.map_or(("", HOST), |one| (one.1, one.2))
}

pub fn verdict(verdict: Verdict) -> &'static str {
    let one = VERDICTS.iter().find(|one| one.0 == verdict);
    one.map_or("", |one| one.1)
}

pub fn run(state: RunState) -> &'static str {
    match state {
        RunState::Running => "실행 중",
        RunState::Watching => "재발 확인",
        RunState::Stopped => "멈춤",
        RunState::Recurred => "재발함",
        RunState::Finished => "끝남",
    }
}

pub fn step(state: StepState) -> &'static str {
    match state {
        StepState::Pending => "대기",
        StepState::Sending => "실행 중",
        StepState::Done => "완료",
        StepState::Failed => "실패",
        StepState::Unknown => "확인 필요",
    }
}

/// Why a step was not done, or cannot be.
pub fn reason(id: &str) -> String {
    match id {
        "unreachable" => "연결 안 됨".to_owned(),
        "no_answer" => "응답 없음".to_owned(),
        "interrupted" => "서버가 중단됨".to_owned(),
        "no_address" => "커넥터 주소 없음".to_owned(),
        "not_sent" => "전송하지 못함".to_owned(),
        "no_target" => "대상 없음".to_owned(),
        "too_many_targets" => "대상이 너무 많음".to_owned(),
        _ => match id.strip_prefix("status_") {
            Some(code) => format!("응답 {code}"),
            None => id.to_owned(),
        },
    }
}

/// Why an automatic playbook was left to a person.
pub fn held(id: &str) -> &'static str {
    match id {
        "stopped" => "자동 실행 안 함, 전체 중지",
        "several" => "자동 실행 안 함, 둘 이상 맞음",
        "limit" => "자동 실행 안 함, 1시간 한도",
        "not_ready" => "자동 실행 안 함, 할 수 없는 단계",
        _ => "자동 실행 안 함",
    }
}

/// Who changed something: the person by name, if it is known.
pub fn who(actor: &str, name: Option<&str>) -> String {
    let kind = match actor {
        "person" => "사람",
        "program" => "API",
        "playbook" => "플레이북",
        "restore" => "백업 복원",
        _ => "상관분석",
    };
    name.unwrap_or(kind).to_owned()
}

pub fn severity(id: &str) -> (&'static str, usize) {
    match id {
        "critical" => ("긴급", 4),
        "high" => ("높음", 3),
        "medium" => ("보통", 2),
        "low" => ("낮음", 1),
        _ => ("정보", 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopped_work_is_named() {
        let named = |work: &[&str]| {
            let work: Vec<String> = work.iter().map(ToString::to_string).collect();
            stalled(&work)
        };
        assert_eq!(named(&[]), None);
        assert_eq!(named(&["correlation"]).unwrap(), "상관분석 멈춤");
        let two = named(&["normalization", "retention"]);
        assert_eq!(two.unwrap(), "정규화 외 1개 멈춤");
        // One that a later server has.
        assert_eq!(named(&["x"]).unwrap(), "서버 처리 멈춤");
    }

    #[test]
    fn what_has_no_name_is_shown_by_its_id() {
        let labels: Labels = serde_json::from_str(
            r#"{"connectors":{},"kinds":{"a":{"name":"가","icon":"key"},"b":{"name":"나","icon":"new"},"c":{"name":"다"}},"rules":{"r":{"name":"라"}}}"#,
        )
        .unwrap();
        assert_eq!(labels.kind("a"), ("가".to_owned(), KEY));
        // An icon that a later version has.
        assert_eq!(labels.kind("b"), ("나".to_owned(), PLAIN));
        assert_eq!(labels.kind("c"), ("다".to_owned(), PLAIN));
        assert_eq!(labels.kind("other"), ("other".to_owned(), PLAIN));
        assert_eq!(labels.kind(""), (UNCLASSIFIED.to_owned(), DOTS));
        assert_eq!(labels.rule("r"), "라");
        assert_eq!(labels.connector("mine").0, "mine");
    }

    #[test]
    fn every_field_of_a_shipped_connector_has_a_name() {
        // These are shown in another way.
        const OWN: [&str; 7] = [
            "occurred_at",
            "severity",
            "source_severity",
            "kind",
            "rule",
            "techniques",
            "event",
        ];
        let shipped = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../crates/pasu-server/connectors"
        );
        let mut seen = 0;
        for bundle in std::fs::read_dir(shipped).unwrap() {
            let file = bundle.unwrap().path().join("normalize.yaml");
            let text = std::fs::read_to_string(file).unwrap();
            // The assets of a list are not events.
            if !text.contains("name: occurred_at") {
                continue;
            }
            for (_, rest) in text.lines().filter_map(|line| line.split_once("{name: ")) {
                let id = rest.split([',', '}']).next().unwrap();
                let named = SUBJECTS.iter().any(|one| one.0 == id) || field(id) != id;
                assert!(named || OWN.contains(&id), "{id}");
                seen += 1;
            }
        }
        assert!(seen > 50, "{seen}");
    }
}
