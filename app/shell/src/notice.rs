//! What is shown outside of the window while nobody looks at it: the alerts of
//! the server, and that the server cannot be asked.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};

use crate::centre;
use crate::server::{Problem, Server};
use crate::Connection;

const FILE: &str = "notices.json";
const EVERY: Duration = Duration::from_secs(5);
/// As many as the server is asked for.
const PAGE: usize = 200;
/// More alerts than this at once are shown as their number.
const AT_ONCE: usize = 5;
/// A server that restarts is back before this.
const LOST_AFTER: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub enum Permission {
    Allowed,
    Denied,
    Unasked,
    /// The system has no notification center for this app.
    None,
}

/// What can be turned off on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Topic {
    Approval,
    Incident,
    Step,
    Connector,
    Server,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Incident,
    Approval,
    Step,
    Connector,
    Work,
    Storage,
    Backup,
    /// Of a newer server.
    #[serde(other)]
    Other,
}

impl Kind {
    fn topic(self) -> Topic {
        match self {
            Self::Incident => Topic::Incident,
            Self::Approval => Topic::Approval,
            Self::Step => Topic::Step,
            Self::Connector => Topic::Connector,
            Self::Work | Self::Storage | Self::Backup | Self::Other => Topic::Server,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
struct Alert {
    number: i64,
    kind: Kind,
    severity: String,
    incident: Option<i64>,
    subject: Option<String>,
    resolved_at: Option<i64>,
}

/// What opens when a notice is pressed.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", tag = "of")]
pub enum Target {
    Incident { number: i64 },
    Connector { id: String },
    Waiting,
    Status,
}

/// One entry of the notification center. Another one with the same id takes
/// its place.
#[derive(Debug, PartialEq, Eq)]
pub struct Notice {
    pub id: String,
    pub title: String,
    pub body: String,
    pub loud: bool,
    pub target: Target,
}

/// What a person has to be told.
#[derive(Debug, PartialEq, Eq)]
enum News {
    One(Alert),
    /// `more` when the server has others that it was not asked for.
    Many {
        alerts: Vec<Alert>,
        more: bool,
    },
    Lost,
    Ended,
}

impl News {
    /// An account or an address is in none of them, as a locked screen shows
    /// them too. `name` is the one of the rule or the connector.
    fn notice(self, name: Option<String>) -> Notice {
        let alert = match self {
            Self::One(alert) => alert,
            Self::Many { alerts, more } => return many(&alerts, more),
            Self::Lost => {
                return Notice {
                    id: LOST.to_owned(),
                    title: "서버 연결 끊김".to_owned(),
                    body: "1분 넘게 응답 없음".to_owned(),
                    loud: true,
                    target: Target::Status,
                }
            }
            Self::Ended => {
                return Notice {
                    id: LOST.to_owned(),
                    title: "로그인 만료".to_owned(),
                    body: "다시 로그인할 때까지 알림 없음".to_owned(),
                    loud: false,
                    target: Target::Status,
                }
            }
        };
        let severity = match alert.severity.as_str() {
            "critical" => "긴급",
            "high" => "높음",
            "medium" => "보통",
            "low" => "낮음",
            _ => "정보",
        };
        let subject = alert.subject.unwrap_or_default();
        let incident = |needs: &str| {
            let number = alert.incident.unwrap_or_default();
            let title = name.clone().unwrap_or(format!("인시던트 {number}"));
            (title, format!("{severity}, {needs}"))
        };
        let (title, body) = match alert.kind {
            Kind::Incident => incident("처리 필요"),
            Kind::Approval => incident("플레이북 승인 필요"),
            Kind::Step => incident("플레이북 확인 필요"),
            Kind::Connector => (
                name.unwrap_or_else(|| subject.clone()),
                "수신 멈춤".to_owned(),
            ),
            Kind::Work => {
                let work = match subject.as_str() {
                    "normalization" => "정규화",
                    "correlation" => "상관분석",
                    "playbooks" => "플레이북",
                    "retention" => "기록 정리",
                    "alerts" => "알림",
                    _ => "처리",
                };
                ("서버 작업 멈춤".to_owned(), work.to_owned())
            }
            Kind::Storage => {
                let effect = match subject.as_str() {
                    "clearing" => "오래된 기록을 앞당겨 삭제",
                    "refusing" => "이벤트 수신 거부",
                    _ => "여유 공간 확인 필요",
                };
                ("서버 디스크 부족".to_owned(), effect.to_owned())
            }
            Kind::Backup => {
                let reason = match subject.as_str() {
                    "space" => "디스크 여유 부족",
                    _ => "저장 공간에서 상태 확인",
                };
                ("서버 백업 실패".to_owned(), reason.to_owned())
            }
            Kind::Other => ("서버 상태".to_owned(), format!("{severity}, 확인 필요")),
        };
        let target = match (alert.kind, alert.incident) {
            (_, Some(number)) => Target::Incident { number },
            (Kind::Connector, None) => Target::Connector { id: subject },
            _ => Target::Status,
        };
        Notice {
            id: format!("alert-{}", alert.number),
            title,
            body,
            loud: alert.severity == "critical",
            target,
        }
    }
}

const LOST: &str = "server";

fn many(alerts: &[Alert], more: bool) -> Notice {
    let mut counts: BTreeMap<Topic, usize> = BTreeMap::new();
    for alert in alerts {
        *counts.entry(alert.kind.topic()).or_default() += 1;
    }
    let count = |(topic, count): (&Topic, &usize)| {
        let name = match topic {
            Topic::Approval => "승인 요청",
            Topic::Incident => "인시던트",
            Topic::Step => "플레이북",
            Topic::Connector => "커넥터",
            Topic::Server => "서버",
        };
        format!("{name} {count}")
    };
    let counted: Vec<_> = counts.iter().map(count).collect();
    let more = if more { " 이상" } else { "" };
    let incidents = alerts.iter().any(|alert| alert.incident.is_some());
    Notice {
        id: "alerts".to_owned(),
        title: format!("확인할 항목 {}건{more}", alerts.len()),
        body: counted.join(", "),
        loud: alerts.iter().any(|alert| alert.severity == "critical"),
        target: if incidents {
            Target::Waiting
        } else {
            Target::Status
        },
    }
}

/// Tells what is new from what was told.
#[derive(Default)]
struct Watch {
    /// Whether the alerts came one after another until now. What came while
    /// nobody asked is told as one.
    follows: bool,
    lost: Option<Instant>,
    told: bool,
}

impl Watch {
    /// `alerts` begin with the newest. Returns the last number that is known
    /// from now on.
    fn took(
        &mut self,
        seen: Option<i64>,
        off: &BTreeSet<Topic>,
        alerts: Vec<Alert>,
    ) -> (i64, Vec<News>) {
        let newest = alerts.first().map_or(0, |one| one.number);
        // A lower number is of another database, whose alerts are all new.
        let seen = seen.filter(|seen| *seen <= newest).unwrap_or(0);
        let oldest = alerts.last().map_or(0, |one| one.number);
        let more = alerts.len() >= PAGE && oldest > seen + 1;
        let mut new = alerts;
        new.retain(|one| {
            one.number > seen && one.resolved_at.is_none() && !off.contains(&one.kind.topic())
        });
        new.reverse();
        let most = if self.follows { AT_ONCE } else { 1 };
        *self = Self {
            follows: true,
            ..Self::default()
        };
        let news = match new.len() > most {
            true => vec![News::Many { alerts: new, more }],
            false => new.into_iter().map(News::One).collect(),
        };
        (newest, news)
    }

    fn failed(&mut self, problem: Problem, now: Instant) -> Option<News> {
        let news = match problem {
            Problem::Session => News::Ended,
            // It answers, but has no alerts.
            Problem::OldServer => {
                *self = Self::default();
                return None;
            }
            _ if now - *self.lost.get_or_insert(now) < LOST_AFTER => return None,
            _ => News::Lost,
        };
        self.follows = false;
        (!std::mem::replace(&mut self.told, true)).then_some(news)
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
struct Saved {
    /// The last alert that was told.
    seen: Option<i64>,
    off: BTreeSet<Topic>,
}

/// What the page changes and reads.
pub struct Notices {
    saved: Mutex<Saved>,
    /// `None` for a trial, which keeps nothing.
    file: Option<PathBuf>,
    opened: Mutex<Option<Target>>,
}

#[derive(Serialize)]
pub struct Settings {
    permission: Permission,
    off: BTreeSet<Topic>,
}

fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Notices {
    pub fn new(directory: Option<PathBuf>) -> Self {
        let file = directory.map(|directory| directory.join(FILE));
        let text = file
            .as_ref()
            .and_then(|file| std::fs::read_to_string(file).ok());
        let saved = text.and_then(|text| serde_json::from_str(&text).ok());
        Self {
            saved: Mutex::new(saved.unwrap_or_default()),
            file,
            opened: Mutex::new(None),
        }
    }

    fn save(&self, change: impl FnOnce(&mut Saved)) -> Result<(), Problem> {
        let mut saved = lock(&self.saved);
        change(&mut saved);
        let Some(file) = &self.file else {
            return Ok(());
        };
        let text = serde_json::to_string(&*saved).map_err(|_| Problem::Failed)?;
        file.parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::write(file, text))
            .map_err(|_| Problem::Failed)
    }

    pub fn settings(&self) -> Settings {
        Settings {
            permission: centre::permission(),
            off: lock(&self.saved).off.clone(),
        }
    }

    pub fn mute(&self, topic: Topic, off: bool) -> Result<(), Problem> {
        self.save(|saved| {
            if off {
                saved.off.insert(topic);
            } else {
                saved.off.remove(&topic);
            }
        })
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn open(&self, target: Target) {
        *lock(&self.opened) = Some(target);
    }

    /// What was pressed and is not open yet.
    pub fn opened(&self) -> Option<Target> {
        lock(&self.opened).take()
    }
}

impl Server {
    fn alerts(&self) -> Result<Vec<Alert>, Problem> {
        serde_json::from_str(&self.newest_alerts(PAGE)?).map_err(|_| Problem::Failed)
    }

    /// The name of the rule or the connector that an alert is about.
    fn name_of(&self, alert: &Alert) -> Option<String> {
        #[derive(Deserialize)]
        struct Label {
            name: String,
        }
        #[derive(Deserialize)]
        struct Names {
            connectors: BTreeMap<String, Label>,
            rules: BTreeMap<String, Label>,
        }
        #[derive(Deserialize)]
        struct Overview {
            names: Names,
        }
        #[derive(Deserialize)]
        struct Incident {
            rules: Vec<String>,
        }
        #[derive(Deserialize)]
        struct Story {
            incident: Incident,
        }
        let rule = match alert.incident {
            Some(number) => {
                let story = self.read(crate::server::Resource::Incident { number });
                let story: Story = serde_json::from_str(&story.ok()?).ok()?;
                Some(story.incident.rules.last()?.clone())
            }
            None if alert.kind == Kind::Connector => None,
            None => return None,
        };
        let overview = self.read(crate::server::Resource::Overview {
            period: crate::server::Period::Hour,
        });
        let Overview { mut names } = serde_json::from_str(&overview.ok()?).ok()?;
        let label = match rule {
            Some(rule) => names.rules.remove(&rule),
            None => names.connectors.remove(alert.subject.as_deref()?),
        };
        label.map(|label| label.name)
    }
}

/// Asks the server as long as the app runs, with or without a window.
pub fn watch(app: &AppHandle) {
    if !centre::start(app) {
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || {
        let mut watch = Watch::default();
        let mut asked = false;
        loop {
            step(&app, &mut watch, &mut asked);
            std::thread::sleep(EVERY);
        }
    });
}

fn step(app: &AppHandle, watch: &mut Watch, asked: &mut bool) {
    let notices = app.state::<Notices>();
    let Some(server) = app.state::<Connection>().get() else {
        *watch = Watch::default();
        return;
    };
    let allowed = match centre::permission() {
        Permission::Allowed => true,
        Permission::Denied => false,
        // Until there is an answer, alerts pile up and are told as one.
        Permission::Unasked | Permission::None => {
            if !std::mem::replace(asked, true) {
                centre::ask();
            }
            return;
        }
    };
    let Saved { seen, off } = lock(&notices.saved).clone();
    let was_told = watch.told;
    let (newest, news) = match server.alerts() {
        Ok(alerts) => {
            let (newest, news) = watch.took(seen, &off, alerts);
            if was_told {
                centre::remove(LOST);
            }
            (Some(newest), news)
        }
        Err(problem) => {
            let news = watch.failed(problem, Instant::now());
            let news = news.filter(|_| !off.contains(&Topic::Server));
            (None, news.into_iter().collect())
        }
    };
    if allowed {
        for one in news {
            let name = match &one {
                News::One(alert) => server.name_of(alert),
                _ => None,
            };
            centre::show(&one.notice(name));
        }
    }
    // Only now: what is shown twice takes its own place, but what is not shown
    // is lost.
    if newest.is_some() && newest != seen {
        let _ = notices.save(|saved| saved.seen = newest);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(number: i64, kind: &str) -> Alert {
        let incident = matches!(kind, "incident" | "approval" | "step").then_some(number * 10);
        let text = format!(
            r#"{{"number":{number},"kind":"{kind}","severity":"high","incident":{},
            "subject":"fw","opened_at":1,"resolved_at":null,"sent_at":null,"error":null}}"#,
            incident.map_or("null".to_owned(), |number| number.to_string())
        );
        serde_json::from_str(&text).unwrap()
    }

    /// Numbers from `from` to `to`, the newest first.
    fn alerts(from: i64, to: i64) -> Vec<Alert> {
        (from..=to)
            .rev()
            .map(|one| alert(one, "incident"))
            .collect()
    }

    fn numbers(news: &[News]) -> Vec<i64> {
        let number = |one: &News| match one {
            News::One(alert) => alert.number,
            News::Many { alerts, .. } => -(alerts.len() as i64),
            _ => 0,
        };
        news.iter().map(number).collect()
    }

    #[test]
    fn each_alert_is_told_once() {
        let none = BTreeSet::new();
        let mut watch = Watch::default();
        let (seen, news) = watch.took(Some(3), &none, alerts(1, 4));
        assert_eq!((seen, numbers(&news)), (4, vec![4]));
        let (seen, news) = watch.took(Some(seen), &none, alerts(1, 4));
        assert_eq!((seen, numbers(&news)), (4, vec![]));
        let (seen, news) = watch.took(Some(seen), &none, alerts(1, 6));
        assert_eq!((seen, numbers(&news)), (6, vec![5, 6]));
        // Many at once are their number.
        let (_, news) = watch.took(Some(seen), &none, alerts(1, 12));
        assert_eq!(numbers(&news), [-6]);
    }

    #[test]
    fn what_came_while_the_app_was_closed_is_one() {
        let none = BTreeSet::new();
        let (seen, news) = Watch::default().took(Some(2), &none, alerts(1, 5));
        assert_eq!((seen, numbers(&news)), (5, vec![-3]));
        // Resolved meanwhile.
        let mut some = alerts(1, 5);
        some[0].resolved_at = Some(2);
        some[1].resolved_at = Some(2);
        let (seen, news) = Watch::default().took(Some(2), &none, some);
        assert_eq!((seen, numbers(&news)), (5, vec![3]));
        // Nothing was told before, and the server has more than it was asked.
        let (_, news) = Watch::default().took(None, &none, alerts(11, 210));
        let [News::Many { more: true, .. }] = &news[..] else {
            panic!("{news:?}");
        };
        // Another database counts from the beginning.
        let (seen, news) = Watch::default().took(Some(90), &none, alerts(1, 1));
        assert_eq!((seen, numbers(&news)), (1, vec![1]));
    }

    #[test]
    fn what_is_off_is_not_told_later() {
        let off = BTreeSet::from([Topic::Incident]);
        let mut watch = Watch::default();
        let mut some = alerts(1, 3);
        some.insert(0, alert(4, "connector"));
        let (seen, news) = watch.took(Some(0), &off, some.clone());
        assert_eq!((seen, numbers(&news)), (4, vec![4]));
        let (_, news) = watch.took(Some(seen), &BTreeSet::new(), some);
        assert!(news.is_empty());
    }

    #[test]
    fn a_server_that_is_gone_is_told_once_each_time() {
        let none = BTreeSet::new();
        let start = Instant::now();
        let after = |seconds| start + Duration::from_secs(seconds);
        let mut watch = Watch::default();
        for _ in 0..2 {
            watch.took(Some(4), &none, alerts(1, 4));
            assert_eq!(watch.failed(Problem::Unreachable, after(0)), None);
            assert_eq!(watch.failed(Problem::Failed, after(59)), None);
            let news = watch.failed(Problem::Unreachable, after(60));
            assert_eq!(news, Some(News::Lost));
            assert_eq!(watch.failed(Problem::Unreachable, after(65)), None);
        }
        // What came meanwhile is one.
        let (_, news) = watch.took(Some(4), &none, alerts(1, 7));
        assert_eq!(numbers(&news), [-3]);

        // A short restart is not told, and a server without alerts is there.
        watch.failed(Problem::Unreachable, after(70));
        watch.failed(Problem::OldServer, after(75));
        assert_eq!(watch.failed(Problem::Unreachable, after(200)), None);
    }

    #[test]
    fn the_end_of_the_session_is_told_once() {
        let mut watch = Watch::default();
        let now = Instant::now();
        assert_eq!(watch.failed(Problem::Session, now), Some(News::Ended));
        assert_eq!(watch.failed(Problem::Session, now), None);
    }

    #[test]
    fn a_notice_says_what_to_do_and_where() {
        let of = |kind: &str, name: Option<&str>| {
            let notice = News::One(alert(7, kind)).notice(name.map(str::to_owned));
            (notice.title, notice.body, notice.target)
        };
        let incident = Target::Incident { number: 70 };
        let (title, body, target) = of("approval", Some("반복된 로그인 실패"));
        assert_eq!(title, "반복된 로그인 실패");
        assert_eq!(
            (body.as_str(), target),
            ("높음, 플레이북 승인 필요", incident)
        );
        assert_eq!(of("step", None).0, "인시던트 70");
        let connector = Target::Connector {
            id: "fw".to_owned(),
        };
        assert_eq!(
            of("connector", Some("방화벽")),
            ("방화벽".to_owned(), "수신 멈춤".to_owned(), connector)
        );
        let (title, body, target) = of("backup", None);
        assert_eq!((title.as_str(), target), ("서버 백업 실패", Target::Status));
        assert_eq!(body, "저장 공간에서 상태 확인");
        assert_eq!(of("of_a_newer_server", None).2, Target::Status);

        let some = vec![alert(1, "incident"), alert(2, "incident"), alert(3, "work")];
        let notice = News::Many {
            alerts: some,
            more: true,
        }
        .notice(None);
        assert_eq!(notice.title, "확인할 항목 3건 이상");
        assert_eq!(notice.body, "인시던트 2, 서버 1");
        assert_eq!(notice.target, Target::Waiting);
    }

    #[test]
    fn the_last_number_and_what_is_off_outlive_the_app() {
        let directory = std::env::temp_dir().join(format!("pasu-notices-{}", std::process::id()));
        let notices = Notices::new(Some(directory.clone()));
        notices.save(|saved| saved.seen = Some(9)).unwrap();
        notices.mute(Topic::Step, true).unwrap();
        notices.mute(Topic::Server, true).unwrap();
        notices.mute(Topic::Server, false).unwrap();
        let saved = Notices::new(Some(directory.clone())).saved;
        let Saved { seen, off } = saved.into_inner().unwrap();
        assert_eq!((seen, off), (Some(9), BTreeSet::from([Topic::Step])));
        std::fs::write(directory.join(FILE), "{").unwrap();
        assert_eq!(
            lock(&Notices::new(Some(directory.clone())).saved).seen,
            None
        );
        std::fs::remove_dir_all(directory).unwrap();
    }
}
