# <img src="docs/logo.svg" width="38" align="absmiddle" alt=""> pasu

[![CI](https://github.com/CharmingGroot/pasu/actions/workflows/ci.yml/badge.svg?branch=release%2Fv0.5)](https://github.com/CharmingGroot/pasu/actions/workflows/ci.yml?query=branch%3Arelease%2Fv0.5)
[![crates.io](https://img.shields.io/crates/v/pasu-proxy.svg?label=pasu-proxy)](https://crates.io/crates/pasu-proxy)
[![License](https://img.shields.io/badge/license-Apache--2.0-46505b.svg)](LICENSE)

**A Rust security tool that correlates AI agent tool calls with activity observed on Linux.**

[한국어](README.md) · [Deployment](docs/deployment.md) · [Integrations](integrations/README.md) · [Architecture](SPEC/README.md) · [Roadmap](SPEC/releases.md) · [Contributing](CONTRIBUTING.md)

## What was allowed, and what actually happened?

A policy allows two `read_file` calls. The shared worker process tries to open a file once. Which call caused the attempt?

pasu compares tool requests, policy decisions, approval records and kernel events. When the evidence fits both calls, **both remain candidates**. A check for **actions outside the approved scope** is planned for v0.6.

> **Development branch `release/v0.5`** · The examples use this source tree. The 0.3.0 packages on crates.io do not include the run timeline or `pasu-analyze`. [Package availability](SPEC/crate-rollout.md) · [Changelog](CHANGELOG.md)

## Architecture

![Read-only replay compares application requests, guard decisions, approvals and Linux events to assess run membership and possible causes separately](docs/architecture.en.svg)

`pasu-analyze` reads saved records. You can replay a run without starting a proxy or a kernel guard. A call ID can link an application request to a decision. That ID alone cannot establish which call caused a file open.

## Replay a run

On Linux or macOS, install Rust 1.86 or later, a C compiler and `jq`. Start with [eight synthetic records](SPEC/controls/inputs/shared-worker.json). The replay runs locally without an API key, elevated privileges or a running agent.

```sh
git clone --branch release/v0.5 https://github.com/CharmingGroot/pasu.git
cd pasu

records=$(mktemp) &&
  jq -c '.records[]' SPEC/controls/inputs/shared-worker.json > "$records" &&
  cargo run --quiet --locked -p pasu-analyze -- replay --events "$records"
```

```text
run run-1 (complete)
  pasu.ebpf/boot-1:open:3500:700  run membership: candidate
  cause: candidate [run-1/call_a, run-1/call_b]
```

This excerpt wraps the output for one run. `complete` means replay processed all eight input records.

| Question | Evidence in the example |
| --- | --- |
| Who approved the calls? | Both decisions say `allow`. The empty `approvals` list leaves human approval unverified. |
| What happened? | PID 700 tried to open a file once. The event cannot establish whether the process read any bytes. |
| Which run and call were responsible? | The observation has `partial` quality, so `run-1` remains a candidate. Both `call_a` and `call_b` used the same worker. Either could have caused the attempt. |
| Did the action exceed the approved scope? | The records do not specify which files an approver permitted. The answer remains unknown. |

See the [full JSON result](SPEC/examples/replay-shared-worker.json) and [evidence levels](SPEC/observation.md#evidence-levels).

## Compare runs in the console

```sh
cargo run --locked -p pasu-ui --example ui_demo
```

Open the local URL printed in the terminal and select **Runs**. Compare `shared-worker-1` with `dedicated-workers-1` to see how a separate worker lifetime for each call affects attribution.

![The pasu console compares seven synthetic runs by end record, completeness and number of actions with a confirmed cause](docs/timeline.png)

The demo uses a [synthetic report](SPEC/timeline/README.md) and a [mock egress dashboard](docs/console.png). It leaves host network policy unchanged. This branch exposes **Runs** through the `pasu-ui` library and demo. The proxy's `--ui` option alone does not mount it.

## Choose a component

| Goal | Component | Scope |
| --- | --- | --- |
| Investigate a run | [`pasu-analyze`](SPEC/observation.md) | Reads JSONL, SQLite journals and OTLP/JSON files. Reports run membership and possible causes separately. |
| Observe Linux activity and control egress | [`pasu run` · `pasu-daemon`](docs/deployment.md) | An eBPF filter checks destination IPs for a Linux cgroup v2. `pasu run` can also record activity. |
| Review tool calls | [`pasu-proxy`](crates/pasu-proxy/README.md) | Checks tool names in responses routed through the proxy. Allows, denies or requests approval. |

Each component can run independently. `pasu run` does not route model requests through the proxy automatically. Configure both the client's API endpoint and the Linux environment to use both controls. Analysis never changes a guard decision.

### Linux egress and recording

- **Deployment** — Follow the [Linux deployment guide](docs/deployment.md) to prepare a dedicated cgroup and privileges to load eBPF. Attaching to the host root cgroup can cut off administrative access. Set the workload's privileges and isolation separately. Kernel enforcement is unavailable on macOS and Windows.
- **Egress** — The filter uses IPs, including addresses resolved from exact hostnames. It cannot evaluate domain suffixes or inspect TLS payloads. Loopback and certain IPv6 ranges have [exceptions](docs/deployment.md#notes). A connection attempt alone cannot establish a successful transfer.
- **Observation** — `pasu run --events FILE` records run boundaries, program executions and connection attempts. `--watch-path` records file open attempts matching an absolute path prefix. Relative paths and links are not resolved, so the filter can miss accesses.
- **Integrity** — Keep `FILE` with `FILE.chain` and restrict the agent's write access. After recording stops, run `pasu-analyze verify --events FILE`. Detecting a complete rewrite or a matching truncation of both files requires a separately stored [external anchor](SPEC/integrity.md).

### Model API and approvals

The [example policy](deploy/rules.yaml) requires approval for `transfer_funds`. The [rule engine](crates/pasu-rules/README.md) applies the first matching rule. A tool rule checks the name, so this example leaves the amount and recipient to the application.

```sh
cargo build --locked -p pasu-proxy --bin pasu-proxy

registry=$(mktemp) &&
  printf 'approvers:\n' > "$registry" &&
  ./target/debug/pasu-proxy --issue-approver reviewer >> "$registry" &&
  ./target/debug/pasu-proxy --policy deploy/rules.yaml \
    --upstream https://api.openai.com --listen 127.0.0.1:8788 \
    --ui 127.0.0.1:8789 --approvers "$registry"
```

- **Routing** — Point the client's API base URL at `http://127.0.0.1:8788/v1` to forward real requests to OpenAI. For an internal model, change `--upstream` first.
- **Approval** — The startup URL opens the console. Approving or denying a request requires a registered approver's separate token. The issuance command prints the token once to stderr and writes the ID and digest to the registry. Keep both credentials and the registry out of the agent's reach. An absent approver or a timeout results in denial. [Approval contract](SPEC/approval.md)
- **Compatibility** — The proxy supports OpenAI Chat Completions and Responses, Anthropic and Gemini. It buffers streaming responses for inspection. Unknown paths are denied by default. Paths listed with `--passthrough-path` skip inspection. [Envoy ext_proc and LiteLLM integrations](integrations/README.md)

To persist decisions, build `pasu-proxy` with `--features journal` and start it with `--journal PATH`. Replay accepts [journals](SPEC/journal.md) and [OTLP/JSON files](SPEC/events.md). This branch does not accept live OTLP streams.

<details>
<summary>Prompt inspection and redaction options</summary>

Inspection is off by default. Add these flags to the proxy command. Blocking takes priority over redaction.

| Options | Effect |
| --- | --- |
| `--block-pii-kr` | Block requests matching Korean personal data rules |
| `--block-pii-kr --redact` | Replace matches with placeholders |
| `--block-pii-kr --redact --block-rule ko-rrn` | Block resident registration numbers and redact other matches |
| `--presidio-rules recognizers.yaml --presidio-min-score 0.5` | Import supported Presidio patterns and deny lists |

[Korean PII scanner](crates/pasu-pii-kr/README.md) · [Presidio support](crates/pasu-inspect-presidio/README.md). Prompt inspection excludes model response text.

</details>

## Roadmap

| Stage | Capability |
| --- | --- |
| v0.5 development branch | Compare requests, decisions and approvals with Linux activity. Report run membership and possible causes. |
| v0.6 planned | Reconstruct the [policy and scope at approval](https://github.com/CharmingGroot/pasu/issues/168) and evaluate [scope departures](https://github.com/CharmingGroot/pasu/issues/169) separately for each run and call. |
| v0.7 planned | Show how each piece of evidence contributes to a reproducible risk score. |
| v0.8 planned | Add external observation sources and export findings to SIEM systems and OpenTelemetry. |

Versions are targets in the [release plan](SPEC/releases.md). Automatic response to risk scores is unscheduled.

## Development and testing

```sh
cargo test --locked
cargo test --locked -p pasu-analyze -p pasu-correlation -p pasu-observe
```

The first command tests the default workspace members. The second checks the [attribution controls](SPEC/controls/README.md) and replay output. [Privileged Linux tests](.github/workflows/ci.yml) exercise kernel enforcement separately.

- **Operations** · [Operator guide](docs/operations.md) · [Proxy image](deploy/proxy/Dockerfile) · [Docker Compose](deploy/docker-compose.yml) · [Kubernetes sidecar](deploy/proxy/k8s-sidecar.yaml) · [Linux deployment](deploy/k8s/)
- **Implementation** · [Crate composition](docs/adapting.md) · [Event contract](SPEC/events.md) · [Journal](SPEC/journal.md) · [Dependency graph](SPEC/README.md#cargo-dependencies)
- **Project** · [Releases](https://github.com/CharmingGroot/pasu/releases) · [Milestones](https://github.com/CharmingGroot/pasu/milestones) · [Private security reports](SECURITY.md) · [Apache 2.0](LICENSE)
