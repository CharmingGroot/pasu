# pasu-ui

A small web console for [`pasu-core`](https://crates.io/crates/pasu-core). It
holds `Ask` verdicts until a person approves or denies them and shows recent
audit records. Pages are rendered on the server and load no external assets.
Requires Rust 1.86.

```rust,no_run
use pasu_core::{Event, Guard, RuleEngine, Verdict};
use pasu_ui::{Access, Approvers, AuditFeed, UiApprover, DEFAULT_TIMEOUT};
use std::sync::Arc;

struct AskEverything;

impl RuleEngine for AskEverything {
    fn evaluate(&self, _event: &Event) -> Verdict {
        Verdict::Ask("review this action".into())
    }
}

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
let approvers = Approvers::from_path("approvers.yaml")?;
let approver = UiApprover::identified(approvers, DEFAULT_TIMEOUT);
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
- The login URL opens the console. It does not let its holder answer. Keep
  the output that prints it away from the guarded agent all the same.
- The console speaks plain HTTP. Listen on loopback or put TLS in front of it.
- A request without an answer is denied after the timeout.

## Approvers

Answering takes a credential of the approver's own. The operator makes one per
approver with `approvers::issue`, which returns a token and the registry entry
that verifies it:

```yaml
approvers:
  - id: alice
    token_sha256: 6b1f...   # 64 hexadecimal characters
```

- The registry holds a SHA-256 digest and never the token. Hand the token to
  that approver only, over a channel the guarded agent cannot read.
- An approver signs in on the console with the token. The decision records
  then carry the `id`, through `ApprovalResponse::actor`.
- `Approvers::from_path` reads the file again on every sign-in and every
  answer. Removing an entry or replacing its digest ends that approver's
  sessions without a restart. A file that cannot be read or parsed identifies
  nobody.
- With no approver registered every request is denied at once, and the console
  says so.
- A sign-in lasts 12 hours. An answer from someone who is not signed in leaves
  the request waiting.
- The `id` names a credential the operator issued. It does not prove which
  person used it.

`AppState::answer` takes an `Actor` from `Approvers::authenticate`, for a
transport other than the bundled pages. `AppState::decide` names nobody: its
`true` is an approval by nobody, which `pasu-core` denies by default.

`router` returns an axum 0.8 `Router` for an existing server.
`router_with_dashboard` adds `/egress`, a view of the
[pasu](https://github.com/CharmingGroot/pasu) kernel guard that edits its live
IP allowlist.

## License

Apache-2.0
