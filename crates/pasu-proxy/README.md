# pasu-proxy

Checks the tool calls an LLM proposes before the agent receives them. Use it as
a reverse proxy, an Envoy `ext_proc` server or a LiteLLM guardrail. The policy,
the approval flow and the audit records are the same in all three. Requires
Rust 1.86.

## Run

```sh
cargo install --locked pasu-proxy
echo 'approvers:' > approvers.yaml
pasu-proxy --issue-approver alice >> approvers.yaml
pasu-proxy --policy rules.yaml --upstream https://api.openai.com \
  --listen 127.0.0.1:8788 --ui 127.0.0.1:8789 --approvers approvers.yaml
```

Set the agent's API base URL to `http://127.0.0.1:8788/v1`. See
[`pasu-rules`](https://crates.io/crates/pasu-rules) for the policy format.

`--issue-approver` prints the registry entry on standard output and the token
on standard error, once. Give the token to that approver only. The console URL
printed at startup opens the queue; an approver signs in there with the token
to answer, and the decision records name them. Without `--approvers` every
request that needs approval is denied.

| Front end | Option |
| --- | --- |
| Reverse proxy | `--frontend reverse`, the default |
| Envoy, Envoy Gateway, agentgateway | `--frontend ext-proc` |
| LiteLLM | `--frontend litellm` |

Gateway configurations and measured limits are in the
[integration guide](https://github.com/CharmingGroot/pasu/blob/main/integrations/README.md).

## Coverage

- OpenAI-compatible Chat Completions and Responses, Anthropic and Gemini,
  streamed or not. A stream is held until it has been checked.
- An endpoint the format does not name is refused. `--passthrough-path` forwards
  one without inspection.
- A completion that cannot be read is refused.
- A tool that opens its own connection does not pass through this proxy. Use a
  network control for that traffic.

## Features

| Feature | Default | Adds |
| --- | --- | --- |
| `pii-kr` | on | `--block-pii-kr`, Korean personal data in prompts |
| `presidio` | on | `--presidio-rules`, imported Presidio recognizers |
| `ext-proc` | on | The Envoy front end |

Both inspectors stay off until their option is given.

## Library

```rust
use pasu_core::Guard;
use pasu_proxy::{router, Judge, Provider, ProxyState};
use pasu_rules::RulesetEngine;
use std::sync::Arc;

let policy = "rules: []\ndefault: deny\n";
let state = Arc::new(ProxyState {
    judge: Judge {
        guard: Guard::new(RulesetEngine::from_yaml(policy)?, "llm-proxy"),
        provider: Arc::new(Provider::OpenAi),
        inspectors: Vec::new(),
        redaction: Default::default(),
        options: Default::default(),
    },
    client: reqwest::Client::new(),
    upstream_base: "https://api.openai.com".into(),
});
let app: axum::Router = router(state);
# drop(app);
# Ok::<(), Box<dyn std::error::Error>>(())
```

The router is an axum 0.8 `Router` and the client comes from reqwest 0.13.

## License

Apache-2.0
