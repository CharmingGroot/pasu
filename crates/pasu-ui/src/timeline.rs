//! Run timeline: a read-only view of one analysis report.
//!
//! The view reads the JSON document `pasu-analyze replay --format json`
//! prints, and nothing else. It opens no record file, takes no time from the
//! text of an identifier, and changes no decision and no policy: it has no
//! form and no route that writes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::response::Html;
use axum::routing::get;
use axum::{Extension, Router};
use serde::Deserialize;
use serde_json::Value;

use crate::{attribute, escape, page, Nav};

/// Runs on one page of the list.
pub const PAGE_ROWS: usize = 20;
/// The longest filter text kept.
const FILTER_LIMIT: usize = 120;

/// The most bytes read from a report file.
pub const REPORT_LIMIT: u64 = 32 * 1024 * 1024;

/// One analysis report, held for display.
#[derive(Clone)]
pub struct Timeline {
    source: Source,
    reads: Arc<tokio::sync::Semaphore>,
    /// Called where a read of the file begins, for tests that hold reads
    /// there. Nothing in a console that serves.
    on_read: Option<Arc<dyn Fn() + Send + Sync>>,
}

#[derive(Clone)]
enum Source {
    Given(Arc<Value>),
    /// Read again for each page, so a newer report shows without a restart
    /// and one that is gone is not shown from memory.
    File(Arc<std::path::Path>),
}

fn checked(report: Value) -> Result<Value, &'static str> {
    if !report["incidents"].is_array() {
        return Err("not an analysis report: it has no incidents");
    }
    Ok(report)
}

/// Open `path` for reading without waiting on it. A FIFO with no writer
/// would hold an ordinary open for ever, before any limit applies.
fn open(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    options.open(path)
}

fn read(path: &std::path::Path) -> Result<Value, &'static str> {
    use std::io::Read as _;
    let file = open(path).map_err(|_| "the report file cannot be opened")?;
    // Asked of the open file and not of the path: the path may be changed
    // between a look at it and the open.
    let regular = file
        .metadata()
        .map_err(|_| "the report file cannot be read")?
        .is_file();
    if !regular {
        return Err("the report is not a regular file");
    }
    // One byte past the limit is enough to know it is too large.
    let mut bytes = Vec::new();
    file.take(REPORT_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "the report file cannot be read")?;
    if bytes.len() as u64 > REPORT_LIMIT {
        return Err("the report file is larger than the limit");
    }
    checked(serde_json::from_slice(&bytes).map_err(|_| "not an analysis report: not JSON")?)
}

/// Report files being read at once. A read and its parse run off the
/// threads that serve requests, and a page that asks while these are taken
/// waits its turn.
const READS: usize = 2;

impl Timeline {
    /// Show `report`, the JSON document of a replay.
    ///
    /// # Errors
    /// When `report` is not such a document: it has no list of incidents.
    pub fn from_report(report: Value) -> Result<Self, &'static str> {
        Ok(Self {
            source: Source::Given(Arc::new(checked(report)?)),
            reads: Arc::new(tokio::sync::Semaphore::new(READS)),
            on_read: None,
        })
    }

    /// Read a report from JSON text.
    ///
    /// # Errors
    /// When the text is not JSON or not a report.
    pub fn from_json(text: &str) -> Result<Self, &'static str> {
        let report = serde_json::from_str(text).map_err(|_| "not an analysis report: not JSON")?;
        Self::from_report(report)
    }

    /// Show the report in the file at `path`, read again for each page. At
    /// most [`REPORT_LIMIT`] bytes are read.
    ///
    /// # Errors
    /// When the file holds no report now. Later, a file that cannot be read
    /// gives a page that says so, and no run.
    pub fn from_path(path: impl Into<std::path::PathBuf>) -> Result<Self, &'static str> {
        let path: std::path::PathBuf = path.into();
        read(&path)?;
        Ok(Self {
            source: Source::File(path.into()),
            reads: Arc::new(tokio::sync::Semaphore::new(READS)),
            on_read: None,
        })
    }

    async fn report(&self) -> Result<Arc<Value>, &'static str> {
        let path = match &self.source {
            Source::Given(report) => return Ok(report.clone()),
            Source::File(path) => path.clone(),
        };
        // The turn belongs to the read, not to the request. A request that
        // is given up stops waiting here, and the read it began runs on:
        // the turn is handed to that read and returned when it ends.
        let turn = self
            .reads
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| "the report file cannot be read")?;
        let on_read = self.on_read.clone();
        tokio::task::spawn_blocking(move || {
            let _turn = turn;
            if let Some(entered) = on_read {
                entered();
            }
            read(&path).map(Arc::new)
        })
        .await
        .map_err(|_| "the report file cannot be read")?
    }
}

/// The page shown when the report cannot be read. It names the reason and
/// never the file: nothing was shown, which is not the same as no run.
fn unreadable(why: &str) -> String {
    format!(
        "<div class=card><h2>The report could not be read</h2><p class=sub>{}. Nothing is \
         shown, and nothing is known about the runs until a report can be read.</p></div>",
        escape(why)
    )
}

pub(crate) fn router(timeline: Timeline) -> Router {
    Router::new()
        .route("/runs", get(list))
        .route("/runs/run", get(detail))
        .with_state(timeline)
}

/// A list the report leaves out is an empty one.
fn items<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map_or(&[], Vec::as_slice)
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

/// The keys of a run that name more than one of its records. A key is one
/// string, and two records with different sources and identifiers can
/// spell the same one. For such a key the report cannot say which
/// membership and which cause belong to which record, so none is taken.
///
/// Each list is looked through once on its own: a key once among the
/// memberships and once among the causes is one record.
fn shared_keys(incident: &Value) -> HashSet<&str> {
    let mut shared = HashSet::new();
    for (list, field) in [("memberships", "record"), ("causes", "action")] {
        let mut seen = HashSet::new();
        for key in items(incident, list)
            .iter()
            .filter_map(|entry| entry[field].as_str())
        {
            if !seen.insert(key) {
                shared.insert(key);
            }
        }
    }
    shared
}

/// What the list shows of one run.
struct Row<'a> {
    run: &'a str,
    /// False when the launcher recorded no end.
    ended: bool,
    complete: bool,
    actions: usize,
    confirmed: usize,
}

fn rows(report: &Value) -> Vec<Row<'_>> {
    let open: HashSet<&str> = items(report, "notes")
        .iter()
        .filter(|note| note["kind"] == "open_run")
        .map(|note| text(note, "run"))
        .collect();
    items(report, "incidents")
        .iter()
        .map(|incident| {
            let causes = items(incident, "causes");
            let run = text(incident, "run");
            Row {
                run,
                ended: !open.contains(run),
                complete: incident["complete"] == true,
                actions: causes.len(),
                confirmed: {
                    let shared = shared_keys(incident);
                    causes
                        .iter()
                        .filter(|c| c["level"] == "confirmed")
                        .filter(|c| !shared.contains(text(c, "action")))
                        .count()
                },
            }
        })
        .collect()
}

/// Where the list is: what it is narrowed to, how it is ordered, the page,
/// and the run whose row has the focus. All of it is in the address, so
/// going back to the list restores it.
#[derive(Debug, Default, Clone, Deserialize)]
pub(crate) struct Place {
    #[serde(default)]
    q: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    sort: String,
    /// As text: a value that is no number is the first page, not an error.
    #[serde(default)]
    page: String,
    #[serde(default)]
    at: String,
}

impl Place {
    fn clean(mut self) -> Self {
        self.q = self.q.trim().chars().take(FILTER_LIMIT).collect();
        if !["", "complete", "incomplete", "open"].contains(&self.state.as_str()) {
            self.state.clear();
        }
        if !["", "run-desc", "actions"].contains(&self.sort.as_str()) {
            self.sort.clear();
        }
        self
    }

    /// The query of the list at this place, focused on `at`.
    fn query(&self, page: usize, at: &str) -> String {
        let mut parts = Vec::new();
        let mut push = |key: &str, value: &str| {
            if !value.is_empty() {
                parts.push(format!("{key}={}", encode(value)));
            }
        };
        push("q", &self.q);
        push("state", &self.state);
        push("sort", &self.sort);
        if page > 0 {
            push("page", &page.to_string());
        }
        push("at", at);
        parts.join("&")
    }
}

/// Percent-encoding of a query value: everything but unreserved characters.
fn encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// A state as a word, with a class for its colour. Never colour alone.
fn word(class: &str, label: &str) -> String {
    format!("<span class=\"pill {class}\">{}</span>", escape(label))
}

fn level(value: &Value) -> String {
    match value.as_str() {
        Some("confirmed") => word("pill-ok", "confirmed"),
        Some("candidate") => word("pill-warn", "candidate"),
        _ => word("pill-err", "unknown"),
    }
}

/// What one journal's check covers, of the rows this report replayed.
struct Check {
    rows: u64,
    /// Rows the chain holds and that verify.
    chained: u64,
    /// Rows written before the chain existed. No check covers them.
    unchained: u64,
    verified: bool,
    finding: String,
}

impl Check {
    /// `None` when the entry does not say what it covers, or says things
    /// that cannot all be true: such an entry is no check of anything.
    fn read(entry: &Value) -> Option<Self> {
        let check = Self {
            rows: entry["rows"].as_u64()?,
            chained: entry["records"].as_u64()?,
            unchained: entry["unchained"].as_u64()?,
            verified: entry["verified"].as_bool()?,
            finding: entry["finding"]["kind"].as_str()?.to_string(),
        };
        // A verdict and a finding that say the same, and counts that fit in
        // the rows they are counts of.
        let agrees = check.verified == (check.finding == "intact");
        let fits = check
            .chained
            .checked_add(check.unchained)
            .is_some_and(|counted| counted <= check.rows);
        (agrees && fits).then_some(check)
    }

    /// Whether every row this journal gave is in a chain that verifies.
    fn whole(&self) -> bool {
        self.verified && self.unchained == 0 && self.chained == self.rows
    }

    fn line(&self) -> String {
        let rows = self.rows;
        let before = if self.unchained == 0 {
            String::new()
        } else {
            format!(
                " {} row(s) were written before the chain and are not verified.",
                self.unchained
            )
        };
        if self.finding == "no_chain" {
            return format!(
                "<li>{rows} row(s) replayed from a journal that holds no chain: not verified.</li>"
            );
        }
        if !self.verified {
            return format!(
                "<li>{rows} row(s) replayed. The chain does not verify ({}): {} row(s) before \
                 it match.{before}</li>",
                escape(&self.finding),
                self.chained
            );
        }
        if self.whole() {
            return format!(
                "<li>{rows} row(s) replayed, and all {rows} row(s) are in the chain and match.</li>"
            );
        }
        format!(
            "<li>{rows} row(s) replayed. {} row(s) in the chain match.{before}</li>",
            self.chained
        )
    }
}

/// What the report's checks cover, and what they do not. A check is of the
/// rows one journal chained: it says nothing of rows from before the chain,
/// of another journal, or of record lines and export files.
fn integrity(report: &Value) -> String {
    const UNVERIFIED: &str = "<p class=sub><strong>Integrity: not verified.</strong> ";
    let entries = items(report, "integrity");
    if entries.is_empty() {
        return format!(
            "{UNVERIFIED}This report was replayed from record lines with no check of the file. \
             Nothing here says the records are the ones that were written.</p>"
        );
    }
    const UNKNOWN: &str = "<p class=sub><strong>Integrity: range of the check unknown.</strong> \
         The report names a check, and what it says of the rows the check covers is missing, \
         disagrees with itself or cannot be added up. Nothing is taken as verified.</p>";
    let Some(checks) = entries.iter().map(Check::read).collect::<Option<Vec<_>>>() else {
        return UNKNOWN.to_string();
    };
    // What came from inputs that have no check at all. Every count must be
    // there and the sums must exist: a missing count is not a zero.
    let input = &report["input"];
    let count = |key: &str| input[key].as_u64();
    let read = count("records")
        .zip(count("legacy"))
        .zip(count("rejected"))
        .and_then(|((records, legacy), rejected)| {
            records.checked_add(legacy)?.checked_add(rejected)
        });
    let from_journals = checks
        .iter()
        .try_fold(0u64, |sum, check| sum.checked_add(check.rows));
    // More journal rows than everything read is a contradiction, not "none
    // left unchecked".
    let Some(unchecked) = read
        .zip(from_journals)
        .and_then(|(read, journals)| read.checked_sub(journals))
    else {
        return UNKNOWN.to_string();
    };
    let mut lines: String = checks.iter().map(Check::line).collect();
    if unchecked > 0 {
        lines.push_str(&format!(
            "<li>{unchecked} record(s) came from inputs with no check and are not verified.</li>"
        ));
    }
    if input["otlp"].is_object() {
        lines.push_str("<li>OTLP/JSON input has no check and is not verified.</li>");
    }
    let whole = unchecked == 0 && !input["otlp"].is_object() && checks.iter().all(Check::whole);
    let broken = checks
        .iter()
        .any(|check| !check.verified && check.finding != "no_chain");
    let any = checks
        .iter()
        .any(|check| check.verified && check.chained > 0);
    let state = if broken {
        "does not verify"
    } else if whole {
        "matches itself"
    } else if any {
        "partly checked"
    } else {
        "not verified"
    };
    format!(
        "<p class=sub><strong>Integrity: {state}.</strong> A check is of the rows its journal \
         chained, read together with them. No anchor outside the files was compared, so a \
         rewrite of a whole file cannot be ruled out.</p><ul class=list>{lines}</ul>"
    )
}

fn result(report: &Value) -> String {
    if report["complete"] == true {
        word("pill-ok", "complete")
    } else {
        word("pill-warn", "incomplete")
    }
}

async fn list(
    State(timeline): State<Timeline>,
    Extension(nav): Extension<Nav>,
    Query(place): Query<Place>,
) -> Html<String> {
    let body = match timeline.report().await {
        Ok(report) => list_body(&report, place.clean()),
        Err(why) => unreadable(why),
    };
    Html(page("/runs", &body, nav))
}

fn list_body(report: &Value, place: Place) -> String {
    let all = rows(report);
    let total = all.len();
    let needle = place.q.to_lowercase();
    let mut shown: Vec<Row<'_>> = all
        .into_iter()
        .filter(|row| needle.is_empty() || row.run.to_lowercase().contains(&needle))
        .filter(|row| match place.state.as_str() {
            "complete" => row.complete,
            "incomplete" => !row.complete,
            "open" => !row.ended,
            _ => true,
        })
        .collect();
    match place.sort.as_str() {
        "run-desc" => shown.sort_by(|a, b| b.run.cmp(a.run)),
        "actions" => shown.sort_by(|a, b| b.actions.cmp(&a.actions).then(a.run.cmp(b.run))),
        _ => shown.sort_by(|a, b| a.run.cmp(b.run)),
    }
    let pages = shown.len().div_ceil(PAGE_ROWS).max(1);
    let current = place.page.parse::<usize>().unwrap_or(0).min(pages - 1);
    let option = |value: &str, label: &str, chosen: &str| {
        let selected = if value == chosen { " selected" } else { "" };
        format!("<option value=\"{value}\"{selected}>{label}</option>")
    };
    let filter = format!(
        "<form class=inline method=get action=\"/runs\" role=search aria-label=\"Filter runs\">\
         <label class=sr for=q>Run contains</label>\
         <input id=q name=q value=\"{}\" placeholder=\"Run contains\" maxlength={FILTER_LIMIT}>\
         <label class=sr for=state>State</label><select id=state name=state>{}{}{}{}</select>\
         <label class=sr for=sort>Order</label><select id=sort name=sort>{}{}{}</select>\
         <button class=btn>Apply</button></form>",
        attribute(&place.q),
        option("", "Every state", &place.state),
        option("complete", "Complete", &place.state),
        option("incomplete", "Incomplete", &place.state),
        option("open", "No end record", &place.state),
        option("", "Run, A to Z", &place.sort),
        option("run-desc", "Run, Z to A", &place.sort),
        option("actions", "Most actions", &place.sort),
    );
    let body: String = shown
        .iter()
        .skip(current * PAGE_ROWS)
        .take(PAGE_ROWS)
        .map(|row| {
            let focus = if row.run == place.at {
                " autofocus"
            } else {
                ""
            };
            let back = place.query(current, row.run);
            format!(
                "<tr><td class=mono><a{focus} href=\"/runs/run?id={}&amp;back={}\">{}</a></td>\
                 <td>{}</td><td>{}</td><td>{} of {} confirmed</td></tr>",
                encode(row.run),
                encode(&back),
                escape(row.run),
                if row.ended {
                    word("pill-ok", "end recorded")
                } else {
                    word("pill-warn", "no end record")
                },
                if row.complete {
                    word("pill-ok", "complete")
                } else {
                    word("pill-warn", "incomplete")
                },
                row.confirmed,
                row.actions,
            )
        })
        .collect();
    let table = if shown.is_empty() && total == 0 {
        "<p class=empty>This report holds no run. No record of a run is not a record that \
         nothing ran.</p>"
            .to_string()
    } else if shown.is_empty() {
        "<p class=empty>No run matches this filter.</p>".to_string()
    } else {
        format!(
            "<div class=table-wrap tabindex=0><table><thead><tr><th scope=col>Run</th>\
             <th scope=col>End</th><th scope=col>Result</th><th scope=col>Causes of actions</th>\
             </tr></thead><tbody>{body}</tbody></table></div>"
        )
    };
    let step = |to: usize, label: &str, on: bool| {
        if on {
            format!(
                "<a class=\"btn btn-sm\" href=\"/runs?{}\">{label}</a>",
                escape(&place.query(to, ""))
            )
        } else {
            String::new()
        }
    };
    let pager = format!(
        "<nav class=inline aria-label=\"Pages\">{}<span class=muted>Page {} of {pages}</span>{}</nav>",
        step(current.saturating_sub(1), "Previous", current > 0),
        current + 1,
        step(current + 1, "Next", current + 1 < pages),
    );
    let mut out = format!(
        "<div class=card><h2>Runs <span class=count>{}</span></h2>\
         <p class=sub>Result of the whole report: {}. A stored analysis, read-only.</p>{}\
         {filter}{table}{pager}</div>",
        shown.len(),
        result(report),
        integrity(report),
    );
    out.push_str(&beside(report));
    out
}

/// What stands beside every run: it belongs to none of them.
fn beside(report: &Value) -> String {
    let mut out = String::new();
    let unlinked = items(report, "unlinked_tool_requests");
    if !unlinked.is_empty() {
        let rows: String = unlinked
            .iter()
            .map(|request| {
                let claim = request["claimed_run"]
                    .as_str()
                    .map(|run| format!("claims {}", escape(run)))
                    .unwrap_or_else(|| "claims no run".to_string());
                format!(
                    "<tr><td>{}</td><td class=mono>{}</td><td>{}</td><td class=muted>{claim}</td>\
                     <td class=mono>{}</td></tr>",
                    word("pill-warn", "not linked"),
                    escape(text(request, "record")),
                    escape(request["tool"].as_str().unwrap_or("unknown tool")),
                    when(&request["occurred"]),
                )
            })
            .collect();
        out.push_str(&format!(
            "<div class=card><h2>Tool requests linked to nothing <span class=count>{}</span></h2>\
             <p class=sub>Each names no call. The run it claims, its tool and its time link it to \
             no decision and no action.</p><div class=table-wrap tabindex=0><table class=stack><thead><tr>\
             <th scope=col>State</th><th scope=col>Record</th><th scope=col>Tool</th>\
             <th scope=col>Run</th><th scope=col>Occurred</th></tr></thead><tbody>{rows}</tbody>\
             </table></div></div>",
            unlinked.len()
        ));
    }
    let approvals = items(report, "approvals");
    if !approvals.is_empty() {
        let rows: String = approvals
            .iter()
            .map(|a| {
                let who = a["actor_id"].as_str().unwrap_or("nobody identified");
                format!(
                    "<tr><td class=mono>{}/{}</td><td>{}</td><td>{}</td></tr>",
                    escape(text(a, "source")),
                    escape(text(a, "request_id")),
                    escape(text(a, "outcome")),
                    escape(who),
                )
            })
            .collect();
        out.push_str(&format!(
            "<div class=card><h2>Approvals <span class=count>{}</span></h2>\
             <p class=sub>A decision names no run, so approvals are listed apart from runs.</p>\
             <div class=table-wrap tabindex=0><table class=stack><thead><tr><th scope=col>Request</th>\
             <th scope=col>Recorded outcome</th><th scope=col>Approver</th></tr></thead>\
             <tbody>{rows}</tbody></table></div></div>",
            approvals.len()
        ));
    }
    let gaps = items(report, "gaps");
    if !gaps.is_empty() {
        let rows: String = gaps
            .iter()
            .map(|gap| {
                format!(
                    "<li class=row><span>{} <span class=mono>{}</span></span>\
                     <span class=mono>{}</span></li>",
                    word("pill-err", "collection gap"),
                    escape(text(gap, "record")),
                    when(&gap["occurred"]),
                )
            })
            .collect();
        out.push_str(&format!(
            "<div class=card><h2>Collection gaps <span class=count>{}</span></h2>\
             <p class=sub>Records were lost in these intervals. An interval with a gap is not an \
             interval in which nothing happened.</p><ul class=list>{rows}</ul></div>",
            gaps.len()
        ));
    }
    out
}

/// A record a relation rests on: its key, where it came from and how it was
/// obtained.
fn witness(index: &Value, key: &str) -> String {
    let entry = &index[key];
    if !entry.is_object() {
        return format!(
            "<span class=mono>{}</span> <span class=muted>· not in this report's index</span>",
            escape(key)
        );
    }
    // What the report states. A key is one string and either part may hold
    // a slash, so the source is never cut out of it.
    let source = entry["source"].as_str().unwrap_or("not stated");
    let quality = entry["quality"].as_str().unwrap_or("not recorded");
    format!(
        "<span class=mono>{}</span> <span class=muted>· source {} · quality {} · {}</span>",
        escape(key),
        escape(source),
        escape(quality),
        when(&entry["occurred"]),
    )
}

/// Why a candidate was set aside, in words.
fn set_aside(why: &str) -> String {
    match why {
        "other_run" => "belongs to another run".to_string(),
        "unrecorded_run" => "its run was not recorded".to_string(),
        "outside_worker" => "outside the worker that acted".to_string(),
        other => escape(other),
    }
}

/// What one relation rests on, closed until it is asked for.
fn relation(index: &Value, action: &str, member: Option<&Value>, cause: &Value) -> String {
    let rule = |reason: &Value| escape(reason["rule"].as_str().unwrap_or("none"));
    let from = |reason: &Value| match reason["record"].as_str() {
        Some(key) => format!(", from {}", witness(index, key)),
        None => String::new(),
    };
    let membership = member.map_or_else(
        || "<li>No record places this action in the run.</li>".to_string(),
        |m| {
            format!(
                "<li>In this run by rule {}{}</li>",
                rule(&m["reason"]),
                from(&m["reason"])
            )
        },
    );
    let calls = items(cause, "calls").len();
    let records: String = items(cause, "evidence")
        .iter()
        .filter_map(Value::as_str)
        .map(|key| format!("<li>{}</li>", witness(index, key)))
        .collect();
    let stays = match (calls, records.is_empty()) {
        (0, true) => "<li>No candidate stays.</li>".to_string(),
        (0, false) => format!("<li>No candidate stays. Records looked at:<ul>{records}</ul></li>"),
        (n, _) => format!("<li>Candidates that stay: {n}<ul>{records}</ul></li>"),
    };
    let excluded = items(cause, "excluded");
    let aside = if excluded.is_empty() {
        "<li>Nothing was set aside.</li>".to_string()
    } else {
        let lines: String = excluded
            .iter()
            .map(|e| {
                format!(
                    "<li><span class=mono>{}</span>: {}</li>",
                    escape(text(e, "call")),
                    set_aside(text(e, "why"))
                )
            })
            .collect();
        format!("<li>Set aside: {}<ul>{lines}</ul></li>", excluded.len())
    };
    format!(
        "<details><summary>Evidence and alternatives</summary><ul class=evidence>\
         <li>Action record {}</li>{membership}<li>Cause by rule {}{}</li>{stays}{aside}</ul>\
         </details>",
        witness(index, action),
        rule(&cause["reason"]),
        from(&cause["reason"]),
    )
}

/// A time as its record holds it: the clock and the interval
/// `[ns, ns + precision_ns)`. A value that is no such interval is not shown
/// as a time at all.
fn when(occurred: &Value) -> String {
    let interval = || {
        let clock = occurred["clock"]
            .as_str()
            .filter(|clock| !clock.is_empty())?;
        let start = occurred["ns"].as_u64()?;
        let precision = occurred["precision_ns"].as_u64().filter(|ns| *ns > 0)?;
        let end = start.checked_add(precision)?;
        Some(format!("{} [{start}, {end}) ns", escape(clock)))
    };
    interval().unwrap_or_else(|| "time not usable".to_string())
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct Chosen {
    #[serde(default)]
    id: String,
    #[serde(default)]
    back: String,
}

async fn detail(
    State(timeline): State<Timeline>,
    Extension(nav): Extension<Nav>,
    Query(chosen): Query<Chosen>,
) -> Html<String> {
    let body = match timeline.report().await {
        Ok(report) => detail_body(&report, &chosen),
        Err(why) => unreadable(why),
    };
    Html(page("/runs", &body, nav))
}

/// One thing that happened in a run, for ordering by its own clock.
struct Entry {
    ns: Option<u64>,
    html: String,
}

fn detail_body(report: &Value, chosen: &Chosen) -> String {
    // The way back is a query of the list and nothing else: it is put after
    // a fixed path, so no value from the address can lead off this console.
    let back = format!("/runs?{}", chosen.back);
    let back_link = format!(
        "<p class=sub><a autofocus href=\"{}\">Back to the runs</a></p>",
        attribute(&back)
    );
    let Some(incident) = items(report, "incidents")
        .iter()
        .find(|incident| incident["run"] == chosen.id.as_str())
    else {
        return format!("<div class=card><h2>No such run in this report</h2>{back_link}</div>");
    };
    let index = &report["record_index"];
    let open = items(report, "notes")
        .iter()
        .any(|note| note["kind"] == "open_run" && note["run"] == chosen.id.as_str());
    let mut clocks: BTreeMap<String, Vec<Entry>> = BTreeMap::new();
    let mut place = |key: &str, html: String| {
        let occurred = &index[key]["occurred"];
        let clock = occurred["clock"]
            .as_str()
            .unwrap_or("no recorded time")
            .to_string();
        let line = format!(
            "<li class=row><span>{html}</span><span class=\"mono muted\">{}</span></li>",
            when(occurred)
        );
        clocks.entry(clock).or_default().push(Entry {
            ns: occurred["ns"].as_u64(),
            html: line,
        });
    };
    for reference in items(incident, "references") {
        let call = escape(text(reference, "call"));
        for key in items(reference, "requests") {
            let key = key.as_str().unwrap_or_default();
            place(
                key,
                format!("<span class=chip>tool request</span> for call {call} <span class=mono>{}</span>", escape(key)),
            );
        }
        for key in items(reference, "decisions") {
            let key = key.as_str().unwrap_or_default();
            let verdict = index[key]["verdict"].as_str().unwrap_or("decision");
            place(
                key,
                format!("<span class=chip>decision</span> {} for call {call} <span class=mono>{}</span>", crate::verdict_pill(verdict), escape(key)),
            );
        }
    }
    let shared = shared_keys(incident);
    // A key that is not shared names one membership at most.
    let members: HashMap<&str, &Value> = items(incident, "memberships")
        .iter()
        .filter_map(|m| Some((m["record"].as_str()?, m)))
        .collect();
    for cause in items(incident, "causes") {
        let key = text(cause, "action");
        if shared.contains(key) {
            // Shown, so that nothing recorded is hidden, and with no level:
            // the first membership of the key is not this record's.
            place(
                key,
                format!(
                    "<span class=chip>record</span> <span class=mono>{}</span><br>in this run: \
                     not determined · cause: not determined<br><span class=muted>This record \
                     shares its key with another record of the run, so the report does not \
                     say which membership and which evidence are its own.</span>",
                    escape(key)
                ),
            );
            continue;
        }
        let member = members.get(key).copied();
        let membership = member.map_or(Value::Null, |m| m["level"].clone());
        let more = relation(index, key, member, cause);
        let calls: Vec<String> = items(cause, "calls")
            .iter()
            .filter_map(Value::as_str)
            .map(escape)
            .collect();
        let calls = match calls.len() {
            0 => "no call".to_string(),
            1 => format!("call {}", calls[0]),
            n => format!("one of {n} calls, none picked: {}", calls.join(", ")),
        };
        let kind = index[key]["kind"].as_str().unwrap_or("action");
        let evidence: Vec<String> = items(cause, "evidence")
            .iter()
            .filter_map(Value::as_str)
            .map(escape)
            .collect();
        place(
            key,
            format!(
                "<span class=chip>{}</span> <span class=mono>{}</span><br>in this run: {} · \
                 cause: {} {calls}<br><span class=muted>rule {} · evidence {}</span>{more}",
                escape(kind),
                escape(key),
                level(&membership),
                level(&cause["level"]),
                escape(cause["reason"]["rule"].as_str().unwrap_or("none")),
                if evidence.is_empty() {
                    "none".to_string()
                } else {
                    evidence.join(", ")
                },
            ),
        );
    }
    let sections: String = if clocks.is_empty() {
        "<p class=empty>The report names no request, decision or action for this run.</p>"
            .to_string()
    } else {
        clocks
            .into_iter()
            .map(|(clock, mut entries)| {
                entries.sort_by_key(|entry| entry.ns);
                let lines: String = entries.into_iter().map(|entry| entry.html).collect();
                format!(
                    "<h2>Clock: {}</h2><p class=sub>In the order of this clock. Times of \
                     different clocks are not compared.</p><ul class=list>{lines}</ul>",
                    escape(&clock)
                )
            })
            .collect()
    };
    format!(
        "<div class=card><h2 class=mono>{}</h2>{back_link}<p class=sub>End: {} · Result: {}</p>\
         {}</div><div class=card>{sections}</div>",
        escape(&chosen.id),
        if open {
            word("pill-warn", "no end record")
        } else {
            word("pill-ok", "end recorded")
        },
        if incident["complete"] == true {
            word("pill-ok", "complete")
        } else {
            word("pill-warn", "incomplete")
        },
        integrity(report),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};

    /// Reads held where they begin, and how many are there at once.
    #[derive(Default)]
    struct Held {
        inside: AtomicUsize,
        most: AtomicUsize,
        entered: AtomicUsize,
        open: Mutex<bool>,
        opened: Condvar,
    }

    impl Held {
        fn enter(&self) {
            let now = self.inside.fetch_add(1, Ordering::SeqCst) + 1;
            self.most.fetch_max(now, Ordering::SeqCst);
            self.entered.fetch_add(1, Ordering::SeqCst);
            let mut open = self.open.lock().unwrap();
            while !*open {
                open = self.opened.wait(open).unwrap();
            }
            self.inside.fetch_sub(1, Ordering::SeqCst);
        }

        fn release(&self) {
            *self.open.lock().unwrap() = true;
            self.opened.notify_all();
        }

        async fn until_entered(&self, count: usize) {
            for _ in 0..400 {
                if self.entered.load(Ordering::SeqCst) >= count {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            panic!("{count} reads did not begin");
        }
    }

    /// A key is shared when one list names it twice. The same key once in
    /// each list is one record with its membership and its cause.
    #[test]
    fn a_key_is_shared_only_when_one_list_names_it_twice() {
        let incident = serde_json::json!({
            "memberships": [{"record": "once"}, {"record": "twice-here"}, {"record": "twice-here"}],
            "causes": [{"action": "once"}, {"action": "twice-there"}, {"action": "x"},
                {"action": "twice-there"}, {"action": "twice-there"}],
        });
        let mut shared: Vec<&str> = shared_keys(&incident).into_iter().collect();
        shared.sort_unstable();
        assert_eq!(shared, ["twice-here", "twice-there"]);
    }

    /// A report with many records in one run and many open runs. The list
    /// and the detail look each key up once, so the work grows with the
    /// number of records and not with its square.
    #[test]
    fn a_large_run_is_shown_without_comparing_every_record_with_every_other() {
        const RECORDS: usize = 30_000;
        let key = |n: usize| format!("lab/sensor/{n:06}");
        let memberships: Vec<Value> = (0..RECORDS)
            .map(|n| {
                serde_json::json!({"record": key(n), "level": "confirmed",
                "reason": {"rule": "contained"}})
            })
            .collect();
        let causes: Vec<Value> = (0..RECORDS)
            .rev()
            .map(|n| {
                serde_json::json!({"action": key(n), "level": "confirmed", "calls": [],
                "evidence": [], "reason": {"rule": "none"}, "excluded": []})
            })
            .collect();
        let mut incidents = vec![serde_json::json!({"run": "big", "complete": true,
            "references": [], "memberships": memberships, "causes": causes})];
        let mut notes = Vec::new();
        for n in 0..RECORDS {
            incidents.push(serde_json::json!({"run": format!("run-{n:06}"), "causes": []}));
            notes.push(serde_json::json!({"kind": "open_run", "run": format!("run-{n:06}")}));
        }
        let report = serde_json::json!({"incidents": incidents, "notes": notes,
            "record_index": {}});

        let began = std::time::Instant::now();
        let listed = rows(&report);
        let shown = detail_body(
            &report,
            &Chosen {
                id: "big".to_string(),
                back: String::new(),
            },
        );
        let took = began.elapsed();

        let big = listed.iter().find(|row| row.run == "big").unwrap();
        assert_eq!(
            (big.actions, big.confirmed, big.ended),
            (RECORDS, RECORDS, true)
        );
        assert_eq!(listed.iter().filter(|row| !row.ended).count(), RECORDS);
        assert_eq!(shown.matches("<details>").count(), RECORDS);
        assert!(!shown.contains("not determined"));
        assert!(
            took < std::time::Duration::from_secs(5),
            "the list and the detail took {took:?}"
        );
    }

    /// Lets the held reads go when the test ends, however it ends: a held
    /// read would keep the runtime from shutting down.
    struct Release(Arc<Held>);

    impl Drop for Release {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    /// A page that stops waiting does not free its place while the read it
    /// began is still running. Requests are given up, more come, and the
    /// reads under way never pass the limit.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn reads_given_up_by_their_requests_still_count_against_the_limit() {
        let dir = std::env::temp_dir().join(format!("pasu-ui-reads-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("report.json");
        std::fs::write(&file, r#"{"incidents":[]}"#).unwrap();
        let held = Arc::new(Held::default());
        let _release = Release(held.clone());
        let mut timeline = Timeline::from_path(&file).unwrap();
        let hook = held.clone();
        timeline.on_read = Some(Arc::new(move || hook.enter()));

        let ask = |timeline: &Timeline| {
            let timeline = timeline.clone();
            tokio::spawn(async move { timeline.report().await.is_ok() })
        };
        let first: Vec<_> = (0..4).map(|_| ask(&timeline)).collect();
        held.until_entered(READS).await;
        // The requests are given up while two reads are under way.
        for request in &first {
            request.abort();
        }
        for request in first {
            assert!(request.await.unwrap_err().is_cancelled());
        }
        // More come. Their turn has not come: the two reads still run.
        let second: Vec<_> = (0..2).map(|_| ask(&timeline)).collect();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(
            held.entered.load(Ordering::SeqCst),
            READS,
            "a read began past the limit"
        );
        assert_eq!(held.most.load(Ordering::SeqCst), READS);
        // Once the reads under way end, the waiting ones are read.
        held.release();
        for request in second {
            assert!(request.await.unwrap());
        }
        assert_eq!(held.entered.load(Ordering::SeqCst), READS + 2);
        assert!(held.most.load(Ordering::SeqCst) <= READS);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
