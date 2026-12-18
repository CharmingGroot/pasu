//! The run timeline, shown from the report of the synthetic scenes in
//! `SPEC/timeline`. The view is read-only and behind the same access token
//! as every other page.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use pasu_ui::timeline::Timeline;
use pasu_ui::{router, router_with_views, Access, AuditFeed, UiApprover};
use serde_json::{json, Value};
use tower::ServiceExt;

const REPORT: &str = include_str!("../examples/timeline-report.json");
const ADDR: &str = "127.0.0.1:8790";

struct Console {
    app: Router,
    token: String,
}

fn console(report: Value) -> Console {
    let access = Access::generate().unwrap();
    let url = access.login_url(ADDR.parse().unwrap());
    let token = url.split_once("token=").unwrap().1.to_string();
    let timeline = Timeline::from_report(report).unwrap();
    let app = router_with_views(
        UiApprover::new().state(),
        AuditFeed::new(4),
        None,
        Some(timeline),
        access,
    );
    Console { app, token }
}

fn scenes() -> Console {
    console(serde_json::from_str(REPORT).unwrap())
}

impl Console {
    async fn send(&self, method: Method, path: &str, signed_in: bool) -> (StatusCode, String) {
        let mut request = Request::builder().method(method).uri(path);
        if signed_in {
            request = request.header(header::COOKIE, format!("pasu_ui={}", self.token));
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 22)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    async fn get(&self, path: &str) -> String {
        let (status, body) = self.send(Method::GET, path, true).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        body
    }
}

/// The table row of `run` in a list page.
fn row<'a>(html: &'a str, run: &str) -> &'a str {
    html.split("<tr>")
        .find(|row| row.contains(&format!(">{run}</a>")))
        .unwrap_or_else(|| panic!("no row for {run}"))
}

#[tokio::test]
async fn the_timeline_needs_the_access_token_like_every_page() {
    let console = scenes();
    for path in ["/runs", "/runs/run?id=two-concurrent-runs-1"] {
        let (status, body) = console.send(Method::GET, path, false).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        assert!(!body.contains("two-concurrent-runs"), "{path}");
    }
    // A console that was given no report has no such page and no tab to it.
    let access = Access::generate().unwrap();
    let url = access.login_url(ADDR.parse().unwrap());
    let plain = Console {
        app: router(UiApprover::new().state(), AuditFeed::new(4), access),
        token: url.split_once("token=").unwrap().1.to_string(),
    };
    assert_eq!(
        plain.send(Method::GET, "/runs", true).await.0,
        StatusCode::NOT_FOUND
    );
    assert!(!plain.get("/audit").await.contains("href=\"/runs\""));
    assert!(scenes().get("/audit").await.contains("href=\"/runs\""));
}

#[tokio::test]
async fn the_timeline_changes_nothing() {
    let console = scenes();
    for path in ["/runs", "/runs/run?id=two-concurrent-runs-1"] {
        for method in [Method::POST, Method::PUT, Method::DELETE] {
            let (status, _) = console.send(method, path, true).await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{path}");
        }
        let html = console.get(path).await;
        // The only form is the filter, and it reads.
        assert!(!html.to_lowercase().contains("method=post"), "{path}");
        assert!(!html.contains("/decision"), "{path}");
    }
}

#[tokio::test]
async fn two_concurrent_runs_are_listed_apart_and_never_share_an_action() {
    let console = scenes();
    let list = console.get("/runs").await;
    assert!(row(&list, "two-concurrent-runs-1").contains("end recorded"));
    assert!(row(&list, "two-concurrent-runs-2").contains("0 of 1 confirmed"));
    let one = console.get("/runs/run?id=two-concurrent-runs-1").await;
    let two = console.get("/runs/run?id=two-concurrent-runs-2").await;
    assert!(one.contains("boot-0:connect:3500:700") && !one.contains("boot-0:connect:3500:800"));
    assert!(two.contains("boot-0:connect:3500:800") && !two.contains("boot-0:connect:3500:700"));
    // The other run's call is named only as a candidate that was set aside.
    assert!(one.contains("call_0a"));
    for (at, _) in one.match_indices("call_0b") {
        let rest = &one[at..];
        assert!(
            rest.starts_with("call_0b</span>: belongs to another run"),
            "{}",
            &rest[..60]
        );
    }
    // Membership is confirmed and the cause is a candidate, each as a word.
    assert!(
        one.contains("in this run: <span class=\"pill pill-ok\">confirmed</span>"),
        "{one}"
    );
    assert!(
        one.contains("cause: <span class=\"pill pill-warn\">candidate</span>"),
        "{one}"
    );
}

#[tokio::test]
async fn a_cause_with_two_calls_shows_both_and_picks_neither() {
    let console = scenes();
    let shared = console.get("/runs/run?id=shared-worker-1").await;
    assert!(shared.contains("one of 2 calls, none picked"), "{shared}");
    assert!(shared.contains("call_2a") && shared.contains("call_2b"));
    let dedicated = console.get("/runs/run?id=dedicated-workers-1").await;
    assert!(!dedicated.contains("none picked"));
    assert_eq!(
        dedicated
            .matches("cause: <span class=\"pill pill-ok\">confirmed</span>")
            .count(),
        2
    );
    assert!(dedicated.contains("rule worker"));
}

#[tokio::test]
async fn a_missing_end_a_gap_and_an_unlinked_request_are_states_of_their_own() {
    let console = scenes();
    let list = console.get("/runs").await;
    let open = row(&list, "run-without-an-end-record-1");
    assert!(open.contains("no end record") && !open.contains("end recorded"));
    assert!(open.contains("incomplete"));
    // A run under a gap has its end record and is incomplete all the same.
    let gap = row(&list, "collection-gap-1");
    assert!(gap.contains("end recorded") && gap.contains("incomplete"));
    assert!(list.contains("collection gap") && list.contains("boot [6003000, 6004000) ns"));
    assert!(!list.contains('±'));
    // The request that names no call: once, beside the runs, linked to none.
    assert_eq!(list.matches("00f067aa0ba902b7").count(), 1);
    assert!(list.contains("not linked") && list.contains("claims span-without-a-call-id-1"));
    let run = console.get("/runs/run?id=span-without-a-call-id-1").await;
    assert!(!run.contains("00f067aa0ba902b7"));
    assert!(run.contains("names no request, decision or action"));
    // The approval is beside the runs too.
    assert!(list.contains("request-3-1") && list.contains("approver-1"));
    // The whole report is incomplete, and no page says it was verified.
    assert!(list.contains("Result of the whole report: <span class=\"pill pill-warn\">incomplete"));
    assert!(list.contains("Integrity: not verified") && run.contains("Integrity: not verified"));
    assert!(!list.contains("matches itself"));
}

#[tokio::test]
async fn times_of_different_clocks_are_shown_apart_and_in_order() {
    let console = scenes();
    let run = console.get("/runs/run?id=dedicated-workers-1").await;
    let boot = run.find("Clock: boot").unwrap();
    let unix = run.find("Clock: unix").unwrap();
    assert!(boot < unix);
    // Under the boot clock the connects, and under the Unix clock the
    // requests before the decisions, as their records say.
    let request = run.find("trace-dedicated-workers-1:call_1a").unwrap();
    let decision = run.find("pasu-proxy/1:1-0").unwrap();
    assert!(unix < request && request < decision);
    assert!(run[boot..unix].contains("boot-1:connect:3500:710"));
}

#[tokio::test]
async fn the_way_back_restores_the_filter_the_order_the_page_and_the_row() {
    let console = scenes();
    let list = console
        .get("/runs?q=concurrent&state=complete&sort=run-desc")
        .await;
    assert!(list.contains("value=\"concurrent\""));
    assert!(list.contains("<option value=\"run-desc\" selected>"));
    assert!(list.contains("<option value=\"complete\" selected>"));
    let first = list.find(">two-concurrent-runs-2</a>").unwrap();
    let second = list.find(">two-concurrent-runs-1</a>").unwrap();
    assert!(first < second);
    assert!(!list.contains(">shared-worker-1</a>"));
    // The row's link carries where the list was, and which row was chosen.
    let link = "/runs/run?id=two-concurrent-runs-1&amp;back=q%3Dconcurrent%26state%3Dcomplete%26sort%3Drun-desc%26at%3Dtwo-concurrent-runs-1";
    assert!(list.contains(link), "{list}");
    let detail = console
        .get("/runs/run?id=two-concurrent-runs-1&back=q%3Dconcurrent%26state%3Dcomplete%26sort%3Drun-desc%26at%3Dtwo-concurrent-runs-1")
        .await;
    let back = "href=\"/runs?q=concurrent&amp;state=complete&amp;sort=run-desc&amp;at=two-concurrent-runs-1\"";
    assert!(detail.contains(&format!("<a autofocus {back}")), "{detail}");
    // Back on the list, that row and no other takes the keyboard focus.
    let returned = console
        .get("/runs?q=concurrent&state=complete&sort=run-desc&at=two-concurrent-runs-1")
        .await;
    assert_eq!(returned.matches("autofocus").count(), 1);
    assert!(row(&returned, "two-concurrent-runs-1").contains("<a autofocus href="));
    assert_eq!(list.matches("autofocus").count(), 0);
}

#[tokio::test]
async fn a_long_list_is_paged_and_the_page_is_kept() {
    let incidents: Vec<Value> = (0..45)
        .map(|n| {
            json!({"run": format!("run-{n:02}"), "complete": true, "causes": [],
            "memberships": [], "references": [], "observed": []})
        })
        .collect();
    let console = console(json!({"complete": true, "incidents": incidents, "notes": []}));
    let first = console.get("/runs").await;
    assert!(first.contains(">run-00</a>") && first.contains(">run-19</a>"));
    assert!(!first.contains(">run-20</a>"));
    assert!(first.contains("Page 1 of 3") && first.contains("href=\"/runs?page=1\""));
    assert!(!first.contains(">Previous<"));
    let last = console.get("/runs?page=2").await;
    assert!(last.contains(">run-44</a>") && !last.contains(">Next<"));
    assert!(last.contains("back=page%3D2%26at%3Drun-44"));
    // A page past the end is the last page, not an empty one.
    assert!(console.get("/runs?page=99").await.contains(">run-44</a>"));
    // A page that is no number is the first page.
    assert!(console.get("/runs?page=abc").await.contains(">run-00</a>"));
}

#[tokio::test]
async fn values_from_the_report_and_the_address_are_text_and_stay_on_this_console() {
    let hostile = "<script>alert(1)</script>\"onmouseover=\"x";
    let long = "r".repeat(4000);
    let console = console(json!({"complete": false, "notes": [],
        "incidents": [
            {"run": hostile, "complete": false, "causes": [], "memberships": [], "references": [], "observed": []},
            {"run": long, "complete": true, "causes": [], "memberships": [], "references": [], "observed": []}],
        "unlinked_tool_requests": [{"record": hostile, "tool": hostile, "claimed_run": hostile,
            "occurred": {"clock": hostile, "ns": 1, "precision_ns": 1}}]}));
    let list = console.get("/runs").await;
    assert!(!list.contains("<script>alert"), "{list}");
    // Its quotes are text between tags, and in no attribute value.
    for (at, _) in list.match_indices("\"onmouseover=") {
        assert!(
            list[..at].ends_with("&gt;"),
            "{}",
            &list[at.saturating_sub(60)..at + 20]
        );
    }
    assert!(list.contains(&long));
    let detail = console.get("/runs/run?id=%3Cscript%3Ealert(1)%3C%2Fscript%3E%22onmouseover%3D%22x&back=%22%3E%3Cscript%3E").await;
    assert!(!detail.contains("<script>"), "{detail}");
    // Whatever `back` holds, the link starts at this console's list.
    for back in [
        "//evil.example",
        "https%3A%2F%2Fevil.example",
        "%2F%2Fevil.example",
    ] {
        let detail = console.get(&format!("/runs/run?id=x&back={back}")).await;
        assert!(detail.contains("href=\"/runs?"), "{detail}");
        assert!(
            !detail.contains("href=\"//") && !detail.contains("href=\"https:"),
            "{detail}"
        );
    }
    // A run the report does not hold is said to be missing.
    assert!(console
        .get("/runs/run?id=nope")
        .await
        .contains("No such run in this report"));
}

#[tokio::test]
async fn a_report_with_nothing_and_a_checked_journal_say_what_they_are() {
    let empty = console(json!({"complete": true, "incidents": [], "notes": []}));
    let list = empty.get("/runs").await;
    assert!(list.contains("holds no run") && list.contains("not a record that nothing ran"));
    let checked = console(json!({"complete": true, "incidents": [], "notes": [],
        "input": {"records": 12, "legacy": 0, "rejected": 0},
        "integrity": [{"verified": true, "finding": {"kind": "intact"}, "rows": 12,
            "records": 12, "unchained": 0}]}));
    let list = checked.get("/runs").await;
    assert!(list.contains("Integrity: matches itself") && list.contains("all 12 row(s)"));
    assert!(list.contains("No anchor outside the files was compared"));
    assert!(!list.contains("not verified"));
    let broken = console(json!({"complete": true, "incidents": [], "notes": [],
        "input": {"records": 12, "legacy": 0, "rejected": 0},
        "integrity": [{"verified": false, "finding": {"kind": "altered", "seq": 3}, "rows": 12,
            "records": 2, "unchained": 0}]}));
    let list = broken.get("/runs").await;
    assert!(list.contains("Integrity: does not verify") && list.contains("altered"));
    assert!(!list.contains("matches itself"));
    // Something that is no report is refused when the console is set up.
    assert!(Timeline::from_json("{}").is_err() && Timeline::from_json("not json").is_err());
}

/// A console that shows a report file reads it when a page is asked for.
fn from_file(path: &std::path::Path) -> Console {
    let access = Access::generate().unwrap();
    let url = access.login_url(ADDR.parse().unwrap());
    let token = url.split_once("token=").unwrap().1.to_string();
    let timeline = Timeline::from_path(path).unwrap();
    let app = router_with_views(
        UiApprover::new().state(),
        AuditFeed::new(4),
        None,
        Some(timeline),
        access,
    );
    Console { app, token }
}

fn one_run(run: &str) -> String {
    json!({"complete": true, "notes": [], "incidents": [{"run": run, "complete": true,
        "causes": [], "memberships": [], "references": [], "observed": []}]})
    .to_string()
}

#[tokio::test]
async fn a_report_file_is_read_again_for_each_page() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("report.json");
    std::fs::write(&file, one_run("first-run")).unwrap();
    let console = from_file(&file);
    assert!(console.get("/runs").await.contains(">first-run</a>"));
    // A newer report replaces it without a restart.
    std::fs::write(&file, one_run("second-run")).unwrap();
    let list = console.get("/runs").await;
    assert!(list.contains(">second-run</a>") && !list.contains("first-run"));
    assert!(console
        .get("/runs/run?id=second-run")
        .await
        .contains("second-run"));
}

#[tokio::test]
async fn a_report_that_cannot_be_read_is_said_so_and_shows_no_run() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("report.json");
    std::fs::write(&file, one_run("first-run")).unwrap();
    let console = from_file(&file);
    type Change<'a> = (&'a str, Box<dyn Fn() + 'a>);
    let broken: [Change; 4] = [
        ("gone", Box::new(|| std::fs::remove_file(&file).unwrap())),
        (
            "not JSON",
            Box::new(|| std::fs::write(&file, "{not json").unwrap()),
        ),
        (
            "no report",
            Box::new(|| std::fs::write(&file, r#"{"complete":true}"#).unwrap()),
        ),
        (
            "too large",
            Box::new(|| {
                let pad = "x".repeat(pasu_ui::timeline::REPORT_LIMIT as usize);
                let body = format!(r#"{{"pad":"{pad}","incidents":[]}}"#);
                std::fs::write(&file, body).unwrap();
            }),
        ),
    ];
    for (name, change) in broken {
        std::fs::write(&file, one_run("first-run")).unwrap();
        assert!(
            console.get("/runs").await.contains(">first-run</a>"),
            "{name}"
        );
        change();
        for path in ["/runs", "/runs/run?id=first-run"] {
            let html = console.get(path).await;
            assert!(
                html.contains("The report could not be read"),
                "{name} {path}"
            );
            // Neither the last report it read nor an empty list of runs.
            assert!(!html.contains(">first-run</a>"), "{name} {path}");
            assert!(!html.contains("holds no run"), "{name} {path}");
            assert!(!html.contains("xxxxxxxx"), "{name} {path}");
            // The path of the file is the operator's, not the browser's.
            assert!(!html.contains("report.json"), "{name} {path}");
        }
    }
}

#[test]
fn a_file_that_is_no_report_is_refused_when_the_console_is_set_up() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("report.json");
    assert!(Timeline::from_path(&file).is_err());
    std::fs::write(&file, "{}").unwrap();
    assert!(Timeline::from_path(&file).is_err());
    std::fs::write(&file, one_run("a")).unwrap();
    assert!(Timeline::from_path(&file).is_ok());
}

/// Run `work` on another thread and fail if it is still running after two
/// seconds: a read that waits for a writer that never comes.
fn within<T: Send + 'static>(what: &str, work: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(work()));
    wait.recv_timeout(std::time::Duration::from_secs(2))
        .unwrap_or_else(|_| panic!("{what} did not return: it waits on the file"))
}

#[cfg(unix)]
fn fifo(path: &std::path::Path) {
    let _ = std::fs::remove_file(path);
    let made = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .unwrap();
    assert!(made.success());
}

/// A path that is no regular file is refused at once, at setup and for each
/// page. A FIFO nobody writes to would otherwise hold the reader for ever.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_path_that_is_no_regular_file_is_refused_without_waiting() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("report.json");
    // At setup.
    fifo(&file);
    let path = file.clone();
    assert!(within("setup", move || Timeline::from_path(path).is_err()));
    let directory = dir.path().to_path_buf();
    assert!(within("setup on a directory", move || Timeline::from_path(
        directory
    )
    .is_err()));
    // After setup: the file is replaced by a FIFO, then comes back.
    std::fs::remove_file(&file).unwrap();
    std::fs::write(&file, one_run("first-run")).unwrap();
    let console = from_file(&file);
    assert!(console.get("/runs").await.contains(">first-run</a>"));
    fifo(&file);
    for path in ["/runs", "/runs/run?id=first-run"] {
        let html = tokio::time::timeout(std::time::Duration::from_secs(2), console.get(path))
            .await
            .unwrap_or_else(|_| panic!("{path} did not answer: it waits on the file"));
        assert!(html.contains("The report could not be read"), "{path}");
        assert!(html.contains("not a regular file"), "{path}: {html}");
        assert!(!html.contains(">first-run</a>"), "{path}");
    }
    // Other pages of the console answer meanwhile.
    assert!(console.get("/audit").await.contains("Recent decisions"));
    std::fs::remove_file(&file).unwrap();
    std::fs::write(&file, one_run("second-run")).unwrap();
    assert!(console.get("/runs").await.contains(">second-run</a>"));
}

/// The limit is the last size that is read: a report of exactly that many
/// bytes is shown, and one byte more is refused.
#[tokio::test]
async fn a_report_of_exactly_the_limit_is_read_and_one_byte_more_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("report.json");
    let body = one_run("edge-run");
    let limit = pasu_ui::timeline::REPORT_LIMIT as usize;
    // The same JSON, padded with spaces.
    let padded = |len: usize| format!("{body}{}", " ".repeat(len - body.len()));
    std::fs::write(&file, padded(limit)).unwrap();
    assert_eq!(std::fs::metadata(&file).unwrap().len() as usize, limit);
    let console = from_file(&file);
    assert!(console.get("/runs").await.contains(">edge-run</a>"));
    std::fs::write(&file, padded(limit + 1)).unwrap();
    let html = console.get("/runs").await;
    assert!(html.contains("larger than the limit"), "{html}");
    assert!(!html.contains(">edge-run</a>"));
    assert!(Timeline::from_path(&file).is_err());
    std::fs::write(&file, padded(limit)).unwrap();
    assert!(console.get("/runs").await.contains(">edge-run</a>"));
}

fn checked_report(input: Value, integrity: Value, more: Value) -> Value {
    let mut report = json!({"complete": true, "notes": [], "input": input, "integrity": integrity,
        "incidents": [{"run": "run-1", "complete": true, "causes": [], "memberships": [],
            "references": [], "observed": []}]});
    for (key, value) in more.as_object().unwrap() {
        report[key] = value.clone();
    }
    report
}

/// A check covers the rows it chained and no others. Rows written before
/// the chain, rows of another input and a journal with no chain are each
/// said to be outside it, on the list and on a run's page.
#[tokio::test]
async fn a_check_is_shown_for_the_rows_it_covers_and_no_others() {
    let entry = |verified: bool, kind: &str, rows: u64, records: u64, unchained: u64| {
        json!({"verified": verified, "finding": {"kind": kind}, "rows": rows,
            "records": records, "unchained": unchained})
    };
    let input = |records: u64| json!({"records": records, "legacy": 0, "rejected": 0});
    // A journal moved to the chain: two rows from before it, one after.
    let moved = console(checked_report(
        input(3),
        json!([entry(true, "intact", 3, 1, 2)]),
        json!({}),
    ));
    for path in ["/runs", "/runs/run?id=run-1"] {
        let html = moved.get(path).await;
        assert!(html.contains("Integrity: partly checked"), "{path}: {html}");
        assert!(html.contains("3 row(s) replayed"), "{path}");
        assert!(html.contains("1 row(s) in the chain match"), "{path}");
        assert!(
            html.contains("2 row(s) were written before the chain and are not verified"),
            "{path}"
        );
        assert!(
            !html.contains("all 3 row(s)") && !html.contains("Integrity: matches itself"),
            "{path}"
        );
    }
    // A journal with no chain at all.
    let none = console(checked_report(
        input(4),
        json!([entry(false, "no_chain", 4, 0, 4)]),
        json!({}),
    ));
    let html = none.get("/runs").await;
    assert!(html.contains("Integrity: not verified"), "{html}");
    assert!(html.contains("4 row(s) replayed") && html.contains("holds no chain"));
    assert!(!html.contains("match") && !html.contains("does not verify"));
    // A chain that does not verify, with what verified before the break.
    let broken = console(checked_report(
        input(5),
        json!([entry(false, "altered", 5, 2, 0)]),
        json!({}),
    ));
    let html = broken.get("/runs").await;
    assert!(html.contains("Integrity: does not verify") && html.contains("altered"));
    assert!(html.contains("2 row(s) before it match"));
    // Two journals are two checks, and one does not vouch for the other.
    let two = console(checked_report(
        input(5),
        json!([
            entry(true, "intact", 2, 2, 0),
            entry(true, "intact", 3, 1, 2)
        ]),
        json!({}),
    ));
    let html = two.get("/runs").await;
    assert!(html.contains("Integrity: partly checked"));
    assert!(html.contains("all 2 row(s)") && html.contains("1 row(s) in the chain match"));
    // A journal and record lines together: the lines were never checked.
    let mixed = console(checked_report(
        input(7),
        json!([entry(true, "intact", 3, 3, 0)]),
        json!({}),
    ));
    let html = mixed.get("/runs").await;
    assert!(html.contains("Integrity: partly checked"), "{html}");
    assert!(html.contains("4 record(s) came from inputs with no check and are not verified"));
    // The same with an export file among the inputs.
    let exported = console(checked_report(
        json!({"records": 3, "legacy": 0, "rejected": 0, "otlp": {"files": 1, "tool_requests": 0}}),
        json!([entry(true, "intact", 3, 3, 0)]),
        json!({}),
    ));
    let html = exported.get("/runs").await;
    assert!(html.contains("Integrity: partly checked"), "{html}");
    assert!(html.contains("OTLP/JSON input has no check"));
    // No page claims an anchor: the report carries none.
    assert!(!html.contains("anchored up to"));
    // A check entry with no counts is not read as a whole check.
    let bare = console(json!({"complete": true, "notes": [], "incidents": [],
        "integrity": [{"verified": true, "finding": {"kind": "intact"}}]}));
    let html = bare.get("/runs").await;
    assert!(
        html.contains("Integrity: range of the check unknown"),
        "{html}"
    );
    assert!(!html.contains("matches itself"));
    // The same when only the count of rows outside the chain is missing.
    let partial = console(json!({"complete": true, "notes": [], "incidents": [],
        "input": {"records": 3, "legacy": 0, "rejected": 0},
        "integrity": [{"verified": true, "finding": {"kind": "intact"}, "rows": 3, "records": 3}]}));
    let html = partial.get("/runs").await;
    assert!(
        html.contains("Integrity: range of the check unknown"),
        "{html}"
    );
    assert!(!html.contains("matches itself") && !html.contains("row(s) are in the chain"));
}

/// A time is the interval its record holds, on its clock. One that cannot
/// be an interval is said to be unusable and is never shown as a moment.
#[tokio::test]
async fn a_time_is_shown_as_the_interval_its_record_holds() {
    let occurred = |clock: Value, ns: Value, precision: Value| json!({"clock": clock, "ns": ns, "precision_ns": precision});
    let gap = |n: u64, occurred: Value| json!({"record": format!("pasu.ebpf/gap-{n}"), "evidence": "lost", "occurred": occurred});
    let max = u64::MAX;
    let report = json!({"complete": false, "notes": [], "incidents": [], "gaps": [
        gap(1, occurred(json!("boot"), json!(100), json!(50))),
        gap(2, occurred(json!("unix"), json!(7), json!(1))),
        gap(3, occurred(json!("boot"), json!(max), json!(1))),
        gap(4, occurred(json!("boot"), json!(10), json!(0))),
        gap(5, json!({"clock": "boot", "ns": 10})),
        gap(6, occurred(json!("boot"), json!("10"), json!(1))),
        gap(7, occurred(json!(null), json!(10), json!(1))),
        gap(8, occurred(json!("boot"), json!(-5), json!(1))),
    ]});
    let list = console(report).get("/runs").await;
    assert!(
        list.contains("boot [100, 150) ns") && list.contains("unix [7, 8) ns"),
        "{list}"
    );
    assert_eq!(list.matches("time not usable").count(), 6, "{list}");
    assert!(!list.contains('±'));
    assert!(!list.contains(&max.to_string()));
    // On a run's page too: requests, decisions and actions.
    let run = scenes().get("/runs/run?id=dedicated-workers-1").await;
    assert!(run.contains("boot [1003500, 1003501) ns"), "{run}");
    assert!(run.contains("unix [1800000002000000000, "), "{run}");
    assert!(!run.contains('±'));
}

/// Each relation opens to what it rests on: both records with their source
/// and quality, the rule, every candidate that stays, and every candidate
/// that was set aside with the reason.
#[tokio::test]
async fn a_relation_shows_its_evidence_its_quality_and_what_was_set_aside() {
    let all = scenes();
    let dedicated = all.get("/runs/run?id=dedicated-workers-1").await;
    // Closed until asked for, and opened with the keyboard as any summary is.
    assert_eq!(dedicated.matches("<details").count(), 2, "{dedicated}");
    assert!(!dedicated.contains("<details open"));
    assert!(dedicated.contains("<summary>Evidence and alternatives</summary>"));
    // The action as observed: its own evidence and quality.
    assert!(dedicated
        .contains("Action record <span class=mono>pasu.ebpf/boot-1:connect:3500:710</span>"));
    assert!(
        dedicated.contains("source pasu.ebpf · quality observed"),
        "{dedicated}"
    );
    // The record the relation rests on, with its source and quality.
    assert!(
        dedicated.contains("In this run by rule worker, from <span class=mono>pasu.broker/boot-1:4201:3000:start</span>")
    );
    assert!(dedicated.contains("source pasu.broker · quality observed"));
    assert!(dedicated.contains("Nothing was set aside"));

    let shared = all.get("/runs/run?id=shared-worker-1").await;
    // Both candidates stay, each with the record that names it.
    assert!(shared.contains("Candidates that stay: 2"), "{shared}");
    assert!(shared.contains("app.otlp/trace-shared-worker-1:call_2a"));
    assert!(shared.contains("app.otlp/trace-shared-worker-1:call_2b"));
    assert!(shared.contains("source app.otlp · quality observed"));
    // The calls of other runs were set aside, each with why.
    assert!(shared.contains("Set aside: 6"), "{shared}");
    assert!(shared.contains("two-concurrent-runs-1/call_0a</span>: belongs to another run"));
    assert!(!shared.contains("other_run"));

    // What the report does not say is said to be missing, and a reason this
    // console does not know is shown as it is, as text.
    let odd = console(json!({"complete": true, "notes": [], "record_index": {
            "k/a": {"kind": "connect_attempt", "occurred": {"clock": "boot", "ns": 1, "precision_ns": 1}}},
        "incidents": [{"run": "r", "complete": true, "references": [], "observed": [],
            "memberships": [{"record": "k/a", "level": "candidate", "reason": {"rule": "scope"}}],
            "causes": [{"action": "k/a", "level": "unknown", "calls": [], "evidence": ["k/missing"],
                "reason": {"rule": "none"},
                "excluded": [{"call": "r/c", "why": "<b>new_reason</b>"}, {"call": "r/d", "why": "unrecorded_run"},
                    {"call": "r/e", "why": "outside_worker"}]}]}]}));
    let html = odd.get("/runs/run?id=r").await;
    assert!(html.contains("quality not recorded"), "{html}");
    assert!(
        html.contains("k/missing") && html.contains("not in this report"),
        "{html}"
    );
    assert!(
        html.contains("r/c</span>: &lt;b&gt;new_reason&lt;/b&gt;")
            && !html.contains("<b>new_reason")
    );
    assert!(html.contains("r/d</span>: its run was not recorded"));
    assert!(html.contains("r/e</span>: outside the worker that acted"));
    assert!(html.contains("No candidate stays"));
}

/// A whole match is said only when every count it rests on is there and
/// they agree. A report that leaves one out, contradicts itself or holds a
/// count too large to add says nothing certain about the check's range.
#[tokio::test]
async fn a_check_whose_counts_are_missing_or_disagree_is_not_a_whole_match() {
    let entry = json!({"verified": true, "finding": {"kind": "intact"}, "rows": 3,
        "records": 3, "unchained": 0});
    let whole = json!({"records": 3, "legacy": 0, "rejected": 0});
    let with = |input: Value, entry: Value| {
        let mut report = json!({"complete": true, "notes": [], "integrity": [entry],
            "incidents": [{"run": "run-1", "complete": true, "causes": [], "memberships": [],
                "references": [], "observed": []}]});
        if !input.is_null() {
            report["input"] = input;
        }
        report
    };
    let change = |key: &str, value: Value| {
        let mut changed = entry.clone();
        changed[key] = value;
        changed
    };
    let max = u64::MAX;
    let cases: Vec<(&str, Value)> = vec![
        ("no input at all", with(Value::Null, entry.clone())),
        (
            "no count of records",
            with(json!({"legacy": 0, "rejected": 0}), entry.clone()),
        ),
        (
            "no count of rejected lines",
            with(json!({"records": 3, "legacy": 0}), entry.clone()),
        ),
        (
            "a count that is no number",
            with(
                json!({"records": "3", "legacy": 0, "rejected": 0}),
                entry.clone(),
            ),
        ),
        (
            "verified with a finding of no chain",
            with(
                whole.clone(),
                change("finding", json!({"kind": "no_chain"})),
            ),
        ),
        (
            "verified with a finding of altered",
            with(whole.clone(), change("finding", json!({"kind": "altered"}))),
        ),
        (
            "intact and not verified",
            with(whole.clone(), change("verified", json!(false))),
        ),
        (
            "more rows in the chain than replayed",
            with(whole.clone(), change("records", json!(4))),
        ),
        (
            "chained and unchained past the rows",
            with(whole.clone(), change("unchained", json!(1))),
        ),
        (
            "more journal rows than were read",
            with(
                json!({"records": 2, "legacy": 0, "rejected": 0}),
                entry.clone(),
            ),
        ),
        (
            "counts too large to add",
            with(
                json!({"records": max, "legacy": 1, "rejected": 0}),
                entry.clone(),
            ),
        ),
        (
            "rows too large to add",
            with(
                json!({"records": 3, "legacy": 0, "rejected": 0}),
                json!({"verified": true, "finding": {"kind": "intact"}, "rows": max, "records": max, "unchained": 1}),
            ),
        ),
    ];
    for (name, report) in cases {
        let shown = console(report);
        // The list and a run's page say the same.
        for path in ["/runs", "/runs/run?id=run-1"] {
            let html = shown.get(path).await;
            assert!(
                html.contains("Integrity: range of the check unknown"),
                "{name} {path}: {html}"
            );
            assert!(!html.contains("matches itself"), "{name} {path}");
            assert!(
                !html.contains("are in the chain and match"),
                "{name} {path}"
            );
            assert!(!html.contains("partly checked"), "{name} {path}");
        }
    }
    // The same counts, all there and agreeing, are a whole match.
    let html = console(with(whole, entry)).get("/runs").await;
    assert!(html.contains("Integrity: matches itself"), "{html}");
}

/// The source of a record is what the report states it to be. A key is one
/// string and may hold a slash in either part, so no source is cut out of it.
#[tokio::test]
async fn the_source_of_a_record_is_stated_by_the_report_and_never_cut_from_a_key() {
    let occurred = json!({"clock": "boot", "ns": 1, "precision_ns": 1});
    let report = |index: Value| {
        json!({"complete": true, "notes": [], "record_index": index,
            "incidents": [{"run": "r", "complete": true, "references": [], "observed": [],
                "memberships": [{"record": "lab/sensor/a", "level": "candidate", "reason": {"rule": "scope"}}],
                "causes": [{"action": "lab/sensor/a", "level": "unknown", "calls": [], "evidence": [],
                    "reason": {"rule": "none"}, "excluded": []}]}]})
    };
    // The report states the source: it is shown whole.
    let stated = console(report(
        json!({"lab/sensor/a": {"kind": "file_access", "source": "lab/sensor",
        "id": "a", "quality": "observed", "occurred": occurred}}),
    ));
    let html = stated.get("/runs/run?id=r").await;
    assert!(html.contains("source lab/sensor ·"), "{html}");
    assert!(!html.contains("source lab ·"));
    // An older report states none: the source is not known, and not guessed.
    let older = console(report(json!({"lab/sensor/a": {"kind": "file_access",
        "quality": "observed", "occurred": occurred}})));
    let html = older.get("/runs/run?id=r").await;
    assert!(html.contains("source not stated ·"), "{html}");
    assert!(!html.contains("source lab"));
    // A stated source that is no text is not shown as one.
    let odd = console(report(
        json!({"lab/sensor/a": {"kind": "file_access", "source": 7,
        "quality": "observed", "occurred": occurred}}),
    ));
    assert!(odd
        .get("/runs/run?id=r")
        .await
        .contains("source not stated ·"));
}

/// Two records of a run whose keys are the same string. Which membership and
/// which evidence belongs to which cannot be told from the report, so
/// neither is given the other's: a candidate is never shown as confirmed.
#[tokio::test]
async fn records_that_share_a_key_are_shown_as_undetermined_and_never_as_the_first_one() {
    let key = "lab/sensor/x";
    let confirmed = json!({"record": key, "level": "confirmed",
        "reason": {"rule": "contained", "record": "pasu.run/start"}});
    let candidate =
        json!({"record": key, "level": "candidate", "reason": {"rule": "not_fully_bounded"}});
    let cause = |level: &str, call: &str| {
        json!({"action": key, "level": level, "calls": [call],
        "evidence": [format!("app.otlp/{call}")], "reason": {"rule": "claimed_for_run"}, "excluded": []})
    };
    let report = |memberships: Vec<Value>, causes: Vec<Value>| {
        json!({"complete": true, "notes": [], "record_index": {},
            "incidents": [{"run": "run-1", "complete": true, "references": [], "observed": [],
                "memberships": memberships, "causes": causes}]})
    };
    let orders = [
        report(
            vec![confirmed.clone(), candidate.clone()],
            vec![cause("confirmed", "a"), cause("candidate", "b")],
        ),
        report(
            vec![candidate.clone(), confirmed.clone()],
            vec![cause("candidate", "b"), cause("confirmed", "a")],
        ),
    ];
    for (n, report) in orders.into_iter().enumerate() {
        let shown = console(report);
        let detail = shown.get("/runs/run?id=run-1").await;
        // Both records are there, and neither has a level.
        assert_eq!(
            detail.matches("shares its key with another record").count(),
            2,
            "order {n}: {detail}"
        );
        assert!(
            !detail.contains("pill-ok\">confirmed"),
            "order {n}: {detail}"
        );
        assert!(!detail.contains("pill-warn\">candidate"), "order {n}");
        assert!(
            !detail.contains("rule contained") && !detail.contains("<details"),
            "order {n}"
        );
        assert_eq!(
            detail.matches("not determined").count(),
            4,
            "order {n}: {detail}"
        );
        // The list counts no cause of such a record as confirmed.
        let list = shown.get("/runs").await;
        assert!(
            row(&list, "run-1").contains("0 of 2 confirmed"),
            "order {n}: {list}"
        );
    }
    // A key that names one record keeps its level.
    let one = console(report(vec![confirmed], vec![cause("confirmed", "a")]));
    let detail = one.get("/runs/run?id=run-1").await;
    assert!(detail.contains("in this run: <span class=\"pill pill-ok\">confirmed</span>"));
    assert!(row(&one.get("/runs").await, "run-1").contains("1 of 1 confirmed"));
}
