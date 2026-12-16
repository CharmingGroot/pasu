# pasu-ui

A small web console for [`pasu-core`](https://crates.io/crates/pasu-core). It
holds `Ask` verdicts until a person approves or denies them and shows recent
audit records. Pages are rendered on the server and load no external assets.
Requires Rust 1.86.

```rust,no_run
use pasu_core::{Event, Guard, RuleEngine, Verdict};
use pasu_ui::{Access, AuditFeed, UiApprover};
use std::sync::Arc;

struct AskEverything;

impl RuleEngine for AskEverything {
    fn evaluate(&self, _event: &Event) -> Verdict {
        Verdict::Ask("review this action".into())
    }
}

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
let approver = UiApprover::new();
let approvals = approver.state();
let feed = AuditFeed::new(256);
let guard = Guard::with_approver(AskEverything, approver, "my-agent")
    .with_sink(Arc::new(feed.clone()));

let addr = "127.0.0.1:8789".parse()?;
let access = Access::generate()?;
println!("open {}", access.login_url(addr));
pasu_ui::serve(addr, approvals, feed, access).await?;
# drop(guard);
# Ok(())
# }
```

## Access

- Every page and form requires the token created by `Access::generate`. Opening
  the login URL once stores it in a `SameSite=Strict`, `HttpOnly` cookie.
- Anyone who can read the login URL can approve requests. Keep the output that
  prints it away from the guarded agent.
- The console speaks plain HTTP. Listen on loopback or put TLS in front of it.
- A request without an answer is denied after the timeout.

`router` returns an axum 0.8 `Router` for an existing server.
`router_with_dashboard` adds `/egress`, a view of the
[pasu](https://github.com/CharmingGroot/pasu) kernel guard that edits its live
IP allowlist.

## License

Apache-2.0
