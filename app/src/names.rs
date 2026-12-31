//! What the shipped connectors, kinds and rules are called on the screen. The
//! server knows them by an id. An id of a user's own bundle is shown as it is.

pub const DOTS: &str = "M5 12h.01M12 12h.01M19 12h.01";
pub const FLOW: &str = "M4 6c8 0 8 6 16 6M4 18c8 0 8-6 16-6M4 12h16";
pub const CASE: &str = "M12 3 21 19H3zM12 10v4M12 16.6v.1";
pub const LIST: &str = "M4 6h16M4 12h16M4 18h10";
pub const THEME: &str = "M12 4a8 8 0 1 0 0 16zM12 4a8 8 0 0 1 0 16";
pub const PLUG: &str = "M9 3v5M15 3v5M6 8h12v3a6 6 0 0 1-12 0zM12 17v4";
pub const BACK: &str = "M14 6l-6 6 6 6";
pub const CLOSE: &str = "M6 6l12 12M18 6 6 18";
pub const WIDEN: &str = "M8 8l-4 4 4 4M16 8l4 4-4 4M4 12h16";
pub const OFFLINE: &str = "M3.5 9.5c5-4.5 12-4.5 17 0M7 13c3-2.5 7-2.5 10 0M12 17.5v.1M4.5 4l15 16";

const TOOL: &str = "M4 5h16v14H4zM8 10l2.5 2.5L8 15M13 15h3.5";
const FILE: &str = "M6 3h8l4 4v14H6zM14 3v4h4M9 13h6M9 17h4";
const GLOBE: &str = "M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18M3 12h18M12 3c5 5 5 13 0 18c-5-5-5-13 0-18";
const WALL: &str = "M4 5h16v14H4zM4 9.7h16M4 14.3h16M10 5v4.7M15 9.7v4.6M9 14.3V19";
const KEY: &str = "M8 11a4 4 0 1 0 0 8a4 4 0 0 0 0-8M11 12.2 19.5 4M16 7.5l3 3";
const BOT: &str = "M5 9h14v10H5zM12 5v4M9 13.5v1M15 13.5v1";
const USER: &str = "M12 4a4 4 0 1 0 0 8a4 4 0 0 0 0-8M4.5 20c1-4.5 14-4.5 15 0";
const HOST: &str = "M4 5h16v10H4zM9 20h6M12 15v5";
const BELL: &str = "M6 16v-5a6 6 0 0 1 12 0v5l1.5 2h-15zM10 20.5h4";
const EYE: &str = "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12zM12 9.5a2.5 2.5 0 1 0 0 5a2.5 2.5 0 0 0 0-5";
const CHECK: &str = "M5 12.5l4.5 4.5L19 7.5";
const ALERT: &str = "M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18M12 7v6M12 16v.1";
const LINK: &str = "M9 15l6-6M8 11l-2 2a4 4 0 0 0 5.5 5.5l2-2M16 13l2-2a4 4 0 0 0-5.5-5.5l-2 2";
const CHAT: &str = "M4 5h16v11h-9l-4 4v-4H4z";

pub const GROUPS: [&str; 3] = ["에이전트 기록", "외부 기록", "사용자 정의"];

/// A name and an icon.
pub fn connector(id: &str) -> (String, &'static str) {
    let (name, icon) = match id {
        "agent-activity" => ("에이전트 실행 기록", TOOL),
        "generic-alert" => ("외부 경고", WALL),
        "otel-agent" => ("도구와 모델 호출", BOT),
        "pasu-decisions" => ("pasu 판정", EYE),
        _ => (id, LINK),
    };
    (name.to_owned(), icon)
}

/// A name and an icon.
pub fn kind(id: &str) -> (String, &'static str) {
    let (name, icon) = match id {
        "" => ("분류 안 됨", DOTS),
        "action_allowed" => ("허용", CHECK),
        "action_denied" => ("정책 거부", CLOSE),
        "approval_requested" => ("승인 요청", BELL),
        "credential_access" => ("인증 정보 접근", KEY),
        "file_access" => ("파일 접근", FILE),
        "login_failed" => ("로그인 실패", USER),
        "login_succeeded" => ("로그인 성공", USER),
        "model_call" => ("모델 호출", CHAT),
        "network_alert" => ("네트워크 경고", ALERT),
        "network_connection" => ("외부 접속", GLOBE),
        "tool_call" => ("도구 호출", TOOL),
        "tool_call_failed" => ("도구 호출 실패", TOOL),
        // Created by a rule and read by another one.
        "repeated_login_failures" => ("반복된 로그인 실패", USER),
        _ => (id, LINK),
    };
    (name.to_owned(), icon)
}

pub fn rule(id: &str) -> String {
    let name = match id {
        "agent-activity-connection-after-credential-access" => "인증 정보 접근 뒤 외부 접속",
        "generic-alert-login-after-failures" => "연속 실패 뒤 로그인",
        "generic-alert-repeated-login-failures" => "반복된 로그인 실패",
        "pasu-decisions-repeated-denials" => "거부된 행동 반복",
        _ => id,
    };
    name.to_owned()
}

pub fn group(id: &str) -> usize {
    match id {
        "agent" => 0,
        "external" => 1,
        _ => 2,
    }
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

pub fn severity(id: &str) -> (&'static str, usize) {
    match id {
        "critical" => ("긴급", 4),
        "high" => ("높음", 3),
        "medium" => ("보통", 2),
        "low" => ("낮음", 1),
        _ => ("정보", 0),
    }
}
