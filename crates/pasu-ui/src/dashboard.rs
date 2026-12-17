//! Egress control dashboard (roadmap M11).
//!
//! Talks to the guard's control-plane admin socket (pasu-egress M10) over its
//! newline/JSON protocol — pasu-ui does **not** link the eBPF stack, it speaks
//! the wire protocol. Shows Kernel filter coverage, the live allowlist (with
//! add/remove), resolved domains, and a read-only view of the policy ruleset
//! (each rule's verdict + tool/host guard).

use std::path::PathBuf;

use axum::extract::{Form, State};
use axum::response::{Html, Redirect};
use axum::routing::{get, post};
use axum::Router;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::{escape, page, verdict_pill};

/// Client for the guard's admin unix socket.
#[derive(Clone)]
pub struct EgressAdmin {
    socket: PathBuf,
}

/// Live status reported by the guard (mirrors pasu-egress `admin::Status`).
#[derive(Debug, Deserialize)]
pub struct EgressStatus {
    /// cgroup the guard is attached to.
    pub cgroup_path: String,
    /// Whether the eBPF program is currently attached.
    pub attached: bool,
    /// How often allowed domains are re-resolved.
    pub refresh_secs: u64,
    /// Addresses currently in the kernel allowlist.
    #[serde(default)]
    pub allow_ips: Vec<String>,
    /// Domains resolved into the allowlist.
    #[serde(default)]
    pub allow_domains: Vec<String>,
}

impl EgressAdmin {
    /// Talk to the egress guard over its admin socket.
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    /// Send one request line, read one JSON reply line.
    async fn request(&self, line: &str) -> Result<String, String> {
        let stream = UnixStream::connect(&self.socket)
            .await
            .map_err(|e| format!("connect {}: {e}", self.socket.display()))?;
        let (read, mut write) = stream.into_split();
        write
            .write_all(format!("{line}\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut resp = String::new();
        BufReader::new(read)
            .read_line(&mut resp)
            .await
            .map_err(|e| e.to_string())?;
        Ok(resp.trim().to_string())
    }

    /// Read the guard's current state (attach point, allowlist).
    pub async fn status(&self) -> Result<EgressStatus, String> {
        let json = self.request("status").await?;
        serde_json::from_str(&json).map_err(|e| format!("bad status reply: {e}"))
    }

    /// Add an address to the kernel allowlist, live.
    pub async fn allow(&self, ip: &str) -> Result<(), String> {
        ok_reply(self.request(&format!("allow {ip}")).await?)
    }

    /// Remove an address from the kernel allowlist, live.
    pub async fn deny(&self, ip: &str) -> Result<(), String> {
        ok_reply(self.request(&format!("deny {ip}")).await?)
    }
}

fn ok_reply(json: String) -> Result<(), String> {
    #[derive(Deserialize)]
    struct Reply {
        ok: bool,
        #[serde(default)]
        error: Option<String>,
    }
    match serde_json::from_str::<Reply>(&json) {
        Ok(r) if r.ok => Ok(()),
        Ok(r) => Err(r.error.unwrap_or_else(|| "rejected".into())),
        Err(e) => Err(format!("bad reply: {e}")),
    }
}

/// Dashboard state: the admin client + an optional policy file to display.
#[derive(Clone)]
pub struct EgressUi {
    admin: EgressAdmin,
    policy_path: Option<PathBuf>,
}

impl EgressUi {
    /// Mount the egress dashboard against a guard's admin socket.
    /// `policy_path`, when given, is shown read-only next to the live allowlist.
    #[must_use]
    pub fn new(admin: EgressAdmin, policy_path: Option<PathBuf>) -> Self {
        Self { admin, policy_path }
    }
}

/// `/egress` dashboard routes.
pub fn router(ui: EgressUi) -> Router {
    Router::new()
        .route("/egress", get(dashboard))
        .route("/egress/allow", post(allow))
        .route("/egress/deny", post(deny))
        .with_state(ui)
}

#[derive(Deserialize)]
struct IpForm {
    ip: String,
}

async fn allow(State(ui): State<EgressUi>, Form(f): Form<IpForm>) -> Redirect {
    let _ = ui.admin.allow(f.ip.trim()).await;
    Redirect::to("/egress")
}

async fn deny(State(ui): State<EgressUi>, Form(f): Form<IpForm>) -> Redirect {
    let _ = ui.admin.deny(f.ip.trim()).await;
    Redirect::to("/egress")
}

async fn dashboard(
    State(ui): State<EgressUi>,
    nav: Option<axum::Extension<crate::Nav>>,
) -> Html<String> {
    // The egress dashboard is, by definition, mounted here — always show its
    // tab, also when this router is used without the console's own layer.
    let mut egress_tab = nav.map(|axum::Extension(nav)| nav).unwrap_or_default();
    egress_tab.egress = true;
    let status_html = match ui.admin.status().await {
        Ok(s) => render_status(&s),
        Err(e) => format!(
            "<div class=card><h2>Kernel filter</h2>\
             <div class=err-box>guard not reachable — {}<br>start it with \
             <code>--admin-socket &lt;path&gt;</code></div></div>",
            escape(&e)
        ),
    };
    let policy_html = ui
        .policy_path
        .as_deref()
        .map(render_policy)
        .unwrap_or_default();
    Html(page(
        "/egress",
        &format!("{status_html}{policy_html}"),
        egress_tab,
    ))
}

fn render_status(s: &EgressStatus) -> String {
    let attached = if s.attached {
        "<span class=\"pill pill-ok\">Attached</span>"
    } else {
        "<span class=\"pill pill-err\">Detached</span>"
    };
    let ips = if s.allow_ips.is_empty() {
        "<p class=empty>No IP addresses listed.</p>".to_string()
    } else {
        let rows: String = s
            .allow_ips
            .iter()
            .map(|ip| {
                format!(
                    "<li class=row><span class=mono>{}</span>\
                     <form class=row-form method=post action=/egress/deny>\
                     <input type=hidden name=ip value=\"{}\">\
                     <button class=\"btn btn-danger btn-sm\">Remove</button></form></li>",
                    escape(ip),
                    escape(ip).replace('"', "&quot;")
                )
            })
            .collect();
        format!("<ul class=list>{rows}</ul>")
    };
    let domains = if s.allow_domains.is_empty() {
        "<span class=muted>none</span>".to_string()
    } else {
        s.allow_domains
            .iter()
            .map(|d| format!("<span class=chip>{}</span>", escape(d)))
            .collect()
    };
    format!(
        "<div class=card><h2>Kernel filter</h2>\
         <p class=sub>Outbound traffic for the selected control group.</p>\
         <div class=tiles>\
         <div class=tile><div class=k>Control group</div><div class=v>{cg}</div></div>\
         <div class=tile><div class=k>Status</div><div class=v>{attached}</div></div>\
         <div class=tile><div class=k>DNS refresh</div><div class=v>{rs}s</div></div>\
         </div></div>\
         <div class=split><div class=card><h2>Allowed IPs <span class=count>{n}</span></h2>{ips}\
         <form class=inline method=post action=/egress/allow>\
         <label class=sr for=destination>IPv4 address</label><input id=destination name=ip placeholder=\"IPv4 address\" required>\
         <button class=\"btn btn-primary\">Allow IP</button></form></div>\
         <div class=card><h2>Allowed domains</h2>\
         <p class=sub>Addresses update at the DNS refresh interval.</p><div>{domains}</div></div></div>",
        cg = escape(&s.cgroup_path),
        rs = s.refresh_secs,
        n = s.allow_ips.len(),
    )
}

// --- read-only policy view (verdict + tool/host guard per rule) ---

#[derive(Deserialize, Default)]
struct PMatch {
    #[serde(default)]
    tool: Option<String>,
    #[serde(default)]
    host: Option<String>,
}

#[derive(Deserialize)]
struct PRule {
    name: String,
    #[serde(rename = "match", default)]
    matcher: PMatch,
    action: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
struct PRuleset {
    #[serde(default)]
    rules: Vec<PRule>,
    #[serde(default)]
    default: Option<String>,
}

fn render_policy(path: &std::path::Path) -> String {
    let card = |inner: &str| {
        format!("<div class=card><h2>Policy <span class=count>Read only</span></h2><p class=sub>Rules from the configured policy file.</p>{inner}</div>")
    };
    let yaml = match std::fs::read_to_string(path) {
        Ok(y) => y,
        Err(e) => {
            return card(&format!(
                "<div class=err-box>{}</div>",
                escape(&e.to_string())
            ))
        }
    };
    let rs: PRuleset = match yaml_serde::from_str(&yaml) {
        Ok(r) => r,
        Err(e) => {
            return card(&format!(
                "<div class=err-box>parse: {}</div>",
                escape(&e.to_string())
            ));
        }
    };
    let rows: String = rs
        .rules
        .iter()
        .map(|r| {
            let guard = match (&r.matcher.tool, &r.matcher.host) {
                (Some(t), Some(h)) => format!(
                    "<span class=chip>tool: {}</span><span class=chip>host: {}</span>",
                    escape(t),
                    escape(h)
                ),
                (Some(t), None) => format!("<span class=chip>tool: {}</span>", escape(t)),
                (_, Some(h)) => format!("<span class=chip>host: {}</span>", escape(h)),
                _ => "<span class=muted>—</span>".into(),
            };
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td class=muted>{}</td></tr>",
                escape(&r.name),
                guard,
                verdict_pill(&r.action),
                r.reason.as_deref().map(escape).unwrap_or_default()
            )
        })
        .collect();
    let default = rs.default.as_deref().unwrap_or("deny");
    let table = format!(
        "<div class=table-wrap tabindex=0><table class=policy><thead><tr><th scope=col>Rule</th><th scope=col>Match</th><th scope=col>Action</th><th scope=col>Reason</th></tr></thead><tbody>{rows}\
         <tr><td class=muted>default</td><td class=muted>—</td><td>{}</td><td class=muted>No rule matched</td></tr></tbody></table></div>",
        verdict_pill(default)
    );
    card(&table)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_json() {
        let s: EgressStatus = serde_json::from_str(
            r#"{"cgroup_path":"/sys/fs/cgroup","attached":true,"refresh_secs":30,"allow_ips":["1.1.1.1"],"allow_domains":["api.openai.com"]}"#,
        )
        .unwrap();
        assert!(s.attached);
        assert_eq!(s.allow_ips, vec!["1.1.1.1"]);
        assert_eq!(s.allow_domains, vec!["api.openai.com"]);
    }

    #[test]
    fn ok_reply_parses() {
        assert!(ok_reply("{\"ok\":true}".into()).is_ok());
        assert!(ok_reply("{\"ok\":false,\"error\":\"nope\"}".into()).is_err());
    }

    #[test]
    fn renders_status_with_ip_and_remove_button() {
        let html = render_status(&EgressStatus {
            cgroup_path: "/sys/fs/cgroup/agent".into(),
            attached: true,
            refresh_secs: 30,
            allow_ips: vec!["1.1.1.1".into()],
            allow_domains: vec!["api.openai.com".into()],
        });
        assert!(html.contains("1.1.1.1"));
        assert!(html.contains("action=/egress/deny"));
        assert!(html.contains("action=/egress/allow"));
        assert!(html.contains("pill-ok")); // attached badge
    }

    #[test]
    fn renders_policy_verdicts_and_guards() {
        let dir = std::env::temp_dir().join("pasu-ui-policy-test");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("rules.yaml");
        std::fs::write(
            &p,
            "rules:\n  - name: allow-llm\n    match: { host: api.openai.com }\n    action: allow\n  - name: confirm\n    match: { tool: transfer_funds }\n    action: ask\ndefault: deny\n",
        )
        .unwrap();
        let html = render_policy(&p);
        assert!(html.contains("allow-llm"));
        assert!(html.contains("pill-ok")); // allow
        assert!(html.contains("pill-warn")); // ask
        assert!(html.contains("transfer_funds"));
        assert!(html.contains("pill-err")); // default deny
    }

    #[tokio::test]
    async fn unavailable_socket_has_no_edit_form() {
        let ui = EgressUi::new(EgressAdmin::new("/dev/null/missing.sock"), None);
        let Html(html) = dashboard(State(ui), None).await;
        assert!(html.contains("guard not reachable"));
        assert!(!html.contains("action=/egress/allow"));
    }

    #[test]
    fn escape_ip_values_in_forms() {
        let html = render_status(&EgressStatus {
            cgroup_path: "/test".into(),
            attached: true,
            refresh_secs: 30,
            allow_ips: vec![r#"bad" value="#.into()],
            allow_domains: vec![],
        });
        assert!(html.contains("bad&quot; value="));
    }

    #[test]
    fn empty_allowlist_does_not_imply_active_enforcement() {
        let html = render_status(&EgressStatus {
            cgroup_path: "/test".into(),
            attached: false,
            refresh_secs: 30,
            allow_ips: vec![],
            allow_domains: vec![],
        });
        assert!(html.contains("Detached"));
        assert!(html.contains("No IP addresses"));
        assert!(html.contains("for=destination"));
        assert!(!html.contains("every outbound connection is dropped"));
    }
}
