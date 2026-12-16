# <img src="docs/logo.svg" width="40" align="absmiddle" alt=""> pasu

**Record what an AI agent asked for and what it did, per run, and limit both by policy.**

[한국어](README.md) · [Deployment](docs/deployment.md) · [Crate guide](docs/adapting.md) · [Operations](docs/operations.md) · [Releases](https://github.com/CharmingGroot/pasu/releases) · [Apache 2.0](LICENSE)

An LLM gateway sees the requests exchanged with the model. The processes an agent starts, and the connections those processes open themselves, never pass through it. pasu records what each run does in the Linux kernel and drops connections the policy does not allow. It attaches to the gateway you already run to judge tool calls.

| Where | What it sees | What it enforces |
| --- | --- | --- |
| Gateway or proxy | Tool calls the model proposed, and prompts | Refusal by policy and human approval |
| Linux kernel | Programs executed, connection attempts and parent processes | Dropping egress to addresses outside the allowlist |

Both sides write the same [event format](SPEC/events.md), separated by a run identifier. Prompts, tool arguments and response bodies are not recorded.

## Local demo

With Rust and Cargo installed, run the following command from the repository root. Open the local URL printed in the terminal and select **Egress**.

```sh
cargo run --locked -p pasu-ui --example ui_demo
```

The demo uses a mock socket. Adding or removing an IP leaves the host network policy unchanged. This screenshot shows the console under development.

![The pasu egress view shows the kernel attachment, permitted addresses and policy rules](docs/console.png)

## Current scope

| Capability | Component | Status |
| --- | --- | --- |
| Allow, refuse or approve tool calls | `pasu-proxy`, Envoy ext_proc, LiteLLM | 0.3.0 |
| Restrict egress for a Linux cgroup | `pasu run`, `pasu-daemon` | 0.3.0 |
| Inspect and redact personal data in prompts | Proxy inspectors | 0.3.0 |
| Store and replay decisions with their time | `pasu-proxy --journal` | In development |
| Record programs executed, connections attempted and opens of watched paths per run | `pasu run --events` | In development |
| Linking requests to actions, risk scoring | | [Planned](https://github.com/CharmingGroot/pasu/milestones) |
| OpenTelemetry GenAI conventions, in and out | | [Planned](https://github.com/CharmingGroot/pasu/issues/155) |

Capabilities in development are on the release branch. crates.io has 0.3.0.

The proxy cannot see direct socket connections. The kernel guard cannot read TLS payloads or determine what data an agent sent to an allowed address. If your gateway already handles refusal and approval, use the kernel guard and the records alone.

## Write a policy

The [example policy](deploy/rules.yaml) uses the first matching rule. This example allows the model endpoint and requires approval for transfers.

```yaml
rules:
  - name: allow-model
    match: { host: api.openai.com }
    action: allow
  - name: review-transfer
    match: { tool: transfer_funds }
    action: ask
    reason: Review the transfer before sending
default: deny
```

### Run the proxy

```sh
cargo run --locked -p pasu-proxy --bin pasu-proxy -- \
  --policy deploy/rules.yaml --upstream https://api.openai.com \
  --listen 127.0.0.1:8788 --ui 127.0.0.1:8789
```

Point the agent's API base URL at `http://127.0.0.1:8788/v1`. This example forwards real requests to OpenAI. Set `--upstream` to your internal model endpoint for a private deployment. The approval UI prints a URL with an access token once at startup. Keep that line away from the agent, since anyone who opens it can approve requests. An absent reviewer or a timeout results in denial.

The proxy supports OpenAI-compatible, Anthropic and Gemini formats. It buffers SSE responses before checking tool calls.

- An endpoint the format does not name, such as embeddings or files, is refused. Use `--passthrough-path` to forward one without inspection.
- A completion response that cannot be read is refused. With an inspector on, an unreadable prompt is refused as well.
- `--max-request-bytes` (32 MiB) and `--max-response-bytes` (64 MiB) limit what the proxy buffers.

### Attach to an existing gateway

Envoy-based gateways and LiteLLM can call pasu for the same decisions. The gateway keeps carrying the traffic.

```sh
# Envoy, Envoy Gateway or agentgateway over ext_proc
pasu-proxy --frontend ext-proc --listen 0.0.0.0:8791 --policy deploy/rules.yaml

# LiteLLM guardrail
pasu-proxy --frontend litellm --listen 127.0.0.1:8790 --policy deploy/rules.yaml
```

Send the request and response bodies to pasu and keep the gateway's failure mode closed. LiteLLM needs the supplied guardrail to hold streamed responses. See [integrations](integrations/README.md) for configurations and measured limits.

### Linux egress policy

The kernel guard requires Linux, cgroup v2 and privileges to load eBPF. Use a dedicated cgroup. Attaching to the host root cgroup can interrupt administrative access. Check privileges and isolation separately for commands launched by `pasu run`.

```sh
sudo pasu-daemon --policy deploy/rules.yaml --cgroup-path /sys/fs/cgroup/my-agent
```

The guard installs literal IPs and periodically resolves exact domain names. The kernel cannot evaluate domain suffixes or tool approvals. Check access to DNS and other services the workload needs.

## Run records

With `--events`, pasu writes the start and end of the run and, between them, each program executed and each connection attempted in its cgroup, as JSON lines. `--watch-path` adds opens of files under a prefix. Keep the file where the guarded command cannot write.

```sh
sudo pasu run --policy deploy/rules.yaml --events /var/log/pasu/run.jsonl \
  --watch-path /etc/ --watch-path /home/agent/.ssh/ -- ./agent
```

```json
{"kind":"run_start","claimed_run":"…","scope":{"cgroup":11725,"generation":1704709300000}}
{"kind":"process_start","target":{"path":"/usr/bin/curl"},"process":{"pid":32632},"parent":{"pid":32630}}
{"kind":"connect_attempt","target":{"endpoint":{"host":"203.0.113.9","port":443}},"process":{"pid":32632}}
{"kind":"run_end","claimed_run":"…"}
```

The example shows some of the fields. Two runs at once stay apart: a record is bound to a run only inside that run's cgroup and lifetime. A record outside every lifetime is kept without a run and marked unknown. Records the kernel could not store are counted in a gap record. A run that leaves a process behind gets no end record. An open is compared by the path the command passed, so access through a relative path or a link can be missed.

## Request inspection and redaction

Inspectors are off by default. Append the relevant options to the proxy command.

| Options | Effect |
| --- | --- |
| `--block-pii-kr` | Block requests matching Korean PII rules |
| `--block-pii-kr --redact` | Replace matches with irreversible placeholders |
| `--block-pii-kr --redact --block-rule ko-rrn` | Block resident registration numbers and redact other matches |
| `--presidio-rules recognizers.yaml --presidio-min-score 0.5` | Import supported Presidio patterns and deny lists |

Blocking wins if two rules disagree. The [Korean PII scanner](crates/pasu-pii-kr/README.md) uses regular expressions and validators. Unstructured identifiers such as names and model response text are outside its request inspection scope. The [Presidio importer](crates/pasu-inspect-presidio/README.md) reports unsupported patterns and low scores.

## Deployment and development

- [Proxy image](deploy/proxy/Dockerfile) · [Kubernetes sidecar](deploy/proxy/k8s-sidecar.yaml) · [Docker Compose](deploy/docker-compose.yml) · [Linux deployment](deploy/k8s/)
- [Deployment guide](docs/deployment.md) · [Inspectors, policies and audit sinks](docs/adapting.md) · [CI](https://github.com/CharmingGroot/pasu/actions/workflows/ci.yml)
- [Contributing](CONTRIBUTING.md) · [Report a vulnerability privately](SECURITY.md) · [Changelog](CHANGELOG.md)

```sh
cargo test --locked
cargo bench -p pasu-rules -p pasu-proxy
```

The default tests skip kernel enforcement. Build the [Aya](https://github.com/aya-rs/aya) components with nightly and `bpf-linker` on Linux and test them in an isolated environment. [Falco](https://github.com/falcosecurity/falco) inspired the YAML syntax. The policy engine does not execute the full Falco rule language.

The [roadmap](https://github.com/CharmingGroot/pasu/milestones) tracks relations within a run, incident correlation, risk scoring and scoring improvements.
