# Changelog

All notable changes to pasu are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Breaking

- **`OtelSink` sends OTLP over HTTP instead of gRPC.** The endpoint is the
  base URL of the receiver, usually port 4318 instead of 4317, and
  `/v1/traces` is added to it. The sink no longer needs a Tokio runtime. The
  OpenTelemetry packages move from 0.27 to 0.33.
- **`pasu-events` wire version 2.** `Event` gains `parent`, `target` and `cause`,
  so code that builds one with a struct literal must set them. `target` names a
  tool, a path or an endpoint; arguments and reason text stay out. Version 1
  records still decode and keep their bytes.
  ([#152](https://github.com/CharmingGroot/pasu/issues/152))
- **An approval counts only when it names a verified approver.** A `Guard`
  now denies an approval whose response carries no `actor`, and records
  `approval not accepted, approver not identified (HITL)`. An approver that
  implements `Approver::approve` alone names nobody, so its `true` no longer
  allows. Implement `Approver::respond` and set the actor where the
  credential is verified, or call `require_identified_approver(false)` to
  keep the earlier behaviour while moving. What the rules allow or deny on
  their own is unchanged.
  ([#159](https://github.com/CharmingGroot/pasu/issues/159))
- **The approval console no longer answers on the access token alone.** In
  `pasu-ui` and `pasu-proxy --ui`, opening the printed URL shows the queue and
  the audit view. Answering needs an approver token. Without `--approvers`
  every `Ask` is denied at once: run `pasu-proxy --issue-approver <id>` for
  each approver, append the printed entries under `approvers:` in a file and
  pass it with `--approvers`. `UiApprover::new` and `with_timeout` register
  nobody; use `UiApprover::identified`. `AppState::decide` approves as nobody
  and is therefore denied; use `AppState::answer`. The decision form now
  sends the request key in `id` instead of the queue number.
  ([#159](https://github.com/CharmingGroot/pasu/issues/159))

- **`pasu-events` `Event` gains `approval`.** Code that builds an `Event`
  with a struct literal must set it. A reader built before wire version 3
  refuses a decision that carries an approval, so upgrade the readers of a
  journal before the guard that writes approvals to it. `pasu-correlation`
  rules are now `pasu-correlation/2` and `Analysis` gains `approvals`.
  ([#159](https://github.com/CharmingGroot/pasu/issues/159))

- **`pasu_core::AuditRecord` gains `call`.** Code that builds an
  `AuditRecord` with a struct literal must set it; `AuditRecord::new` is
  unchanged. The field is not serialized, so the four-field JSON line is the
  same. ([#163](https://github.com/CharmingGroot/pasu/pull/163))
- **An approver name that cannot be an identifier is no name.** A guard takes
  a blank name, one over 256 bytes or one with a control character as an
  approval by nobody and denies it. Before, such a name allowed the action
  and the journal stored the decision without its approval. The guard checks
  the string only; authenticating the approver stays with the approver. See
  `SPEC/approval.md`.
  ([#159](https://github.com/CharmingGroot/pasu/issues/159))

- **`pasu run --events` refuses a record file it cannot chain.** A file
  that already holds records and has no `FILE.chain` beside it, such as one
  written by an earlier version, is no longer appended to: the run fails
  before its command starts and nothing is changed. Keep the file and pass a
  new path. A pair that does not verify is refused the same way.
  ([#158](https://github.com/CharmingGroot/pasu/issues/158))

- **`pasu-inspect-pii-kr` moves into `pasu-pii-kr`.** Replace the dependency
  with `pasu-pii-kr` and its `inspector` feature, and
  `pasu_inspect_pii_kr::PiiKr` with `pasu_pii_kr::PiiKr`. The feature is off by
  default, so the scanner alone still depends on no pasu package. Version 0.3.0
  of the old package stays in the registry and gets no successor.
  ([#231](https://github.com/CharmingGroot/pasu/issues/231))

### Changed

- **`pasu-daemon` is built from the `pasu-cli` package.** The binary keeps its
  name, options and `journal` feature. Build it with
  `cargo build -p pasu-cli --bin pasu-daemon`; `-p pasu-daemon` no longer
  selects a package. The container image still holds both programs.
  ([#231](https://github.com/CharmingGroot/pasu/issues/231))

### Added

- **The incident list names what an incident is about.** The hosts, accounts
  and addresses of its events, and how many events of each kind, instead of the
  one entity that the rule compared. `GET /v1/incidents` has them as `targets`
  and `kinds`. The database moves to schema 4.
- **An asset shows the rules that wait with its events.** `GET
  /v1/assets/{number}` has them as `rules`, each with the number of events of
  each kind and the time when the last one stops to count.
- **A connector is added in the desktop app.** 관리 > 커넥터 추가 lists the
  bundles that come with the server, with their event types, rules and
  playbooks. After 추가 it shows the address and, once, the token for the
  sender, and when the first record came. 연결 of an added connector replaces
  its token or removes it. `GET /v1/templates` has the bundles, and
  `GET /v1/setup` names the path of each connector in `path`.
- **A connector is made from sample records.** `POST /v1/drafts` takes JSON
  records and answers with the files of a bundle that reads them, the fields,
  severities and kinds it chose, and the events they become. It guesses from
  names and the form of values, and stores nothing. 관리 > 커넥터 추가 >
  예시로 만들기 shows the events while the choices are changed.
- **Old events are removed.** `retention_days` in the configuration of
  `pasu-server` says how long they are kept, 90 days without it. The events of
  a finding or an incident stay. When the disk runs low, the oldest go earlier,
  and at last the server answers 503 until there is room. `GET /v1/storage` has
  the room, the size of the database and how many records were removed or
  refused, and the desktop app shows them under 저장 공간. `pasu-server compact`
  makes the file smaller. The database moves to schema 12.
- **A server that stops its work is noticed.** `GET /v1/health` says for
  normalization, correlation, playbooks and retention whether it goes on, when
  it was last done and why it fails; `/readyz` stays about taking records. With
  `heartbeat` in the configuration, `pasu-server` sends a request to an address
  at an interval while all of them go on, so that a service outside can tell
  someone when the requests end. The desktop app shows what stopped.
- **The server says when a person is needed.** An incident that waits for an
  approval or is severe, a playbook that cannot go on, a connector that went
  silent, work that stopped and a disk that fills up are alerts under
  `GET /v1/alerts`. Each is one alert for as long as it lasts, also after a
  restart. With `alerts` in the configuration, `pasu-server` sends them in
  signed webhooks that have the kind, the severity and the number of the
  incident, gathers those of one minute and tries again until they arrive. The
  database moves to schema 13.
- **Settings in the desktop app.** The page 관리 edits every file of a connector
  bundle. It checks a change before it is used, shows the file and the line of
  a problem and how the last records would be classified, and opens earlier
  versions. Before a change is used, one more step shows the lines that differ
  and the kinds, rules and playbooks that it reaches.
- **A release has an installer of the desktop app for macOS.** One `.dmg` for
  both kinds of Mac, with macOS 13.1 or later, and its checksum. It has no
  signature of an Apple developer, so macOS asks before the first start.
- **The app says when there is a newer version.** The version in the menu then
  opens the page to download it. The app asks GitHub for the latest release when
  a person signs in and every six hours, and sends nothing about the person.
- **The event list opens with the counts of its filter.** With a filter on, the
  connectors and kinds of all events were there for a moment.
- **`pasu-server` reads Wazuh alerts.** The connector bundle `wazuh` takes the
  lines of `alerts.json`, names logins, repeated failures, web scans and
  attacks, network alerts, changed files and malware, and has a rule for a
  login after repeated failures and one for a web attack after a scan.
- **A new `pasu-server` has an account to start with.** It is `admin` with the
  password `admin1234`. A server with `behind_tls_proxy: true` does not get it.
  Replace the password in the menu of the app.
- **An incident shows how far its handling is.** A line of stages goes from
  waiting over the steps of the playbook to the resolution. The steps of an
  open playbook are there before the approval, and the targets of a step are
  marked in the graph.
- **The sign-in form does not ask for the address of the server.** The app
  uses `http://127.0.0.1:8787`, where the server listens by default.
  `--address` names another one. Password fields can show their text.
- **Light on the main screen goes all the way.** It passes from the
  connectors over the event types and the rules to the incidents without a
  break, also when a result joins an incident that there was.
- **The desktop app shows that it is signing in and loading.** A ring turns in
  the button, then a line runs around the logo until the first numbers are
  there, also at a start with a saved session.
- **Records name the person, and can say why.** A verdict, an approval of a
  playbook, a decision about a step and a changed bundle keep the name of the
  account and an optional reason of one line, which the API takes in `note`.
  Changes with the API token are recorded as `program`. The desktop app shows
  both in the record of an incident and in the versions of a bundle. The
  database moves to schema 10.
- **People sign in to the desktop app with a name and a password.** The accounts
  are in `pasu-server`, and all of them can do the same. The API token makes an
  account and replaces a forgotten password, both also on the sign-in page. A
  session ends after 7 days without use or 30 days, and after five wrong
  passwords a name waits 30 seconds. The app no longer takes the API token and
  `--token-file`; `POST /v1/sessions` returns a token of the session instead.
  The end of the menu shows who is signed in and the version. The database
  moves to schema 9.
- **Connectors can be added while `pasu-server` runs.** `POST /v1/connectors`
  takes the files of a bundle and returns the token for its sender, of which
  only a digest is stored. `POST /v1/connectors/{name}/token` replaces the
  token and `DELETE /v1/connectors/{name}` stops receiving and keeps the
  events. Both refuse the connectors of the configuration file. The database
  moves to schema 11.
- **Connector bundles can be changed while `pasu-server` runs.** Every bundle
  in use is stored as a revision. `POST /v1/connectors/{name}/checks` names
  what is wrong with a changed one by file and line, and otherwise reads the
  last records with it to say which kinds would differ, and names in
  `effects` the kinds, rules and playbooks that the change reaches.
  `POST /v1/connectors/{name}/revisions` stores it and uses it for the next
  events. A playbook that would then start without a person needs its name in
  the request. `GET /v1/setup` has all connectors, rules and playbooks. After
  such a change the files of the directory no longer count at a start;
  `pasu-server import` takes them again and `pasu-server export` writes the
  bundles in use. The database moves to schema 8.
- **What a playbook did can be taken back.** An action of a connector names
  its opposite, as in `block-source: { target: src_ip, undo: unblock-source }`.
  Once a run is over, a person can approve the opposite steps in reverse
  order, also when the incident is resolved, whose state stays as it is. The
  plan names what cannot be taken back, and other incidents that had the same
  done to the same target. A request carries the `webhook-id` of the one that
  it takes back in `undoes`. The database moves to schema 6.
- **Playbooks that start without a person.** `automatic: { per_hour: 5 }` in a
  playbook starts it for a new incident that it fits, once, and for so many
  incidents in an hour. With two that fit, above the limit, or with a step
  that cannot be done, a person decides as before. The incident list of the
  desktop app and `PATCH /v1/automation` stop all of them at once, with those
  that are at work. `pasu-server check` names each and what it asks for. The
  database moves to schema 5.
- **Playbooks.** A connector bundle can have `playbooks/*.yaml`: when one
  fits, and its steps, for a connector or for a person. A person approves the
  steps with their targets on the page of the incident, and `pasu-server` runs
  exactly these. It asks connectors with signed webhooks, sends a step again
  only when it was certainly not carried out, and resolves the incident when
  nothing new happens for the time in `verify`. The database moves to schema 3;
  a backup of the old file is made first.
- **The event and incident lists have a search.** `GET /v1/events` and
  `GET /v1/incidents` take words in `q` and find them in values and in the
  names that the screen shows. `GET /v1/flows` counts what was found by
  connector and kind. Events can also be narrowed by `period`. Whole numbers
  in an event no longer end in `.0`.
- **The lists have a filter next to the search.** Incidents are narrowed by
  severity, state of the playbook, verdict and kinds of events, events by
  severity, and assets by team, check and severity of their incidents.
  `GET /v1/incidents` takes `severity`, `kind`, `run` and `verdict`, and
  `GET /v1/events` and `GET /v1/flows` take `severity`, with a comma between
  several values.
- **`pasu-server` keeps assets, and the desktop app shows them as a graph.** A
  connector with `assets` in its `connector.yaml` describes devices, accounts
  and agents instead of events, and `asset-list` reads them from a CSV file.
  Records of several sources with the same MAC address or name become one
  asset. A device that a source should know and does not have, one with
  different names and two with the same name are pointed out. The page of an
  asset has what fails with it, the values of each source and its incidents.
  `GET /v1/assets` and `GET /v1/assets/{number}` answer the same. The database
  moves to schema 7.
- **The main screen of the desktop app is one graph.** Lines join kinds to
  the rules that read them. A rule under the pointer shows how many of the
  incidents in each state come from it, and a state shows the same for each
  rule. A region that opens grows to the whole width with its trends, and the
  others leave. What is selected looks the same on every screen. `GET /v1/overview`
  returns `incidents` by state for each rule.
- **The desktop app has a menu bar and shortcuts on macOS.** Pages, periods,
  back and refresh have keys, and the arrow keys choose a row of a list.
- **`pasu-server` keeps incidents.** Results of the rules about one entity
  within an hour, or with an event in common, are one incident, which waits,
  runs or is resolved with a verdict. `GET /v1/incidents` lists them and
  `PATCH /v1/incidents/{number}` changes the state, which every incident keeps
  a record of. The API token can change incidents as well as read.
- **Connector bundles name what they contain.** An optional `names.yaml` has the
  names and icons that a screen shows for the connector, its kinds and its
  rules. `GET /v1/overview` returns them as `names`.
- **`pasu-server` receives OpenTelemetry logs and spans.** A connector with
  `records: otlp` takes OTLP over HTTP, as protobuf or JSON, with or without
  gzip. Connectors for the decisions of pasu and for agents that follow the
  conventions for generative AI are included.
- **Decisions can be sent to an OpenTelemetry receiver.** `pasu-proxy`,
  `pasu run` and `pasu-daemon` take `--otlp-endpoint` and `--otlp-token-file`
  when built with the `otel` feature. A receiver that does not answer changes
  no verdict; what it did not take is counted and reported at shutdown.
- **`pasu-server` receives events of other systems.** It takes JSON over HTTP
  with one token per connector, stores each record before it answers, reads it
  with the configuration of the connector and relates the events with rules.
  Connector bundles `generic-alert` and `agent-activity` are included. It
  needs Rust 1.89, listens on the loopback interface unless a TLS proxy is
  stated, and has no effect on the guards. `GET /v1/overview` returns the
  counts of the last hour, day or week by connector, kind and rule.
- **`pasu-journal`**, an opt-in SQLite store for `pasu-events` records with a
  row limit, duplicate and conflict detection and replay from a durable cursor
  after a restart. It bundles SQLite 3.54.1 and refuses older runtimes. No
  default build includes it.
  ([#118](https://github.com/CharmingGroot/pasu/issues/118))
- **Decisions can be kept with their time.** `pasu-audit` gains a `journal`
  feature with `JournalSink`, and `pasu-proxy` built with its `journal` feature
  takes `--journal <path>`. The record holds the verdict, the time, the tool
  name or destination and a digest of the JSONL line. A lost write never changes a verdict and is reported as a
  gap record. ([#148](https://github.com/CharmingGroot/pasu/issues/148))
- **`pasu-observe`** binds host records to one sandbox run. A launcher reports
  each cgroup's lifetime, and a process start, file access or connection is
  given a scope only when one lifetime contains it. It performs no I/O and is
  not published yet. ([#119](https://github.com/CharmingGroot/pasu/issues/119))
- **`pasu run --events <file>`** appends the run's start and end records as
  `pasu-events` JSON lines. The end is written only when the cgroup is empty,
  so a run that left a process behind stays open.
  ([#119](https://github.com/CharmingGroot/pasu/issues/119))
- **`pasu run --events` records what the command did.** The kernel reports each
  program executed and each connection attempted in the run's cgroup, with the
  process, its parent, the path or the destination. Records from two runs at
  once are bound to their own run. Lost records are written as a gap.
  ([#119](https://github.com/CharmingGroot/pasu/issues/119))
- **Tool executions from OpenTelemetry GenAI spans.** `pasu_observe::genai`
  converts `execute_tool` spans in OTLP/JSON to tool request records, following
  release 0.1.0 of the GenAI conventions. Arguments and results are never read.
  `pasu run --events` passes the run identifier to the command as the
  `pasu.run.id` resource attribute.
  ([#155](https://github.com/CharmingGroot/pasu/issues/155))
- `pasu run` and `pasu-daemon` built with the `journal` feature take
  `--journal <path>` and store kernel drops with their time and destination.
  ([#148](https://github.com/CharmingGroot/pasu/issues/148))
- **`pasu run --watch-path <prefix>`** reports opens of paths under a prefix to
  `--events`. The kernel compares the path as the command wrote it, so the
  record is marked partial: relative paths and links are not resolved.
  ([#119](https://github.com/CharmingGroot/pasu/issues/119))
- **Decisions name the tool call they judged.** The proxy reads the provider's
  call identifier in every format it parses, and the journal stores it as the
  same reference a tool request carries. `pasu_core::AuditRecord` gains a `call`
  field that is not serialized, and `Guard::decide_call` accepts the identifier.
  A missing or unusable identifier never changes how a call is judged.
  ([#155](https://github.com/CharmingGroot/pasu/issues/155))
- **Journal totals keep decisions and gap marks apart.** `pasu_journal::Stats`
  gains `gaps`, and the guards print `journal stored N decision(s) and M gap
  mark(s), lost K`. A kernel drop reported as the guard stops is stored. The
  `--journal` help of `pasu run` and `pasu-daemon` no longer promises every
  drop or the time of the drop: repeats are suppressed in the kernel and the
  stored time is when pasu read the drop.
  ([#148](https://github.com/CharmingGroot/pasu/issues/148))
- **Gap records of separate readers no longer share an identifier.** The
  identifier carries the start of the lost interval.
  ([#119](https://github.com/CharmingGroot/pasu/issues/119))
- **A run identifier inherited from an outer run is always removed** from the
  resource attributes of the command, also when the new identifier cannot be
  written in that format. ([#155](https://github.com/CharmingGroot/pasu/issues/155))
- **`pasu-correlation`, unpublished.** Computes per-run relations from
  `pasu-events` records: observed process, file and connection edges, run
  membership, call references and the candidates for the cause of an action.
  A cause is confirmed only inside a worker lifetime recorded by a trusted
  broker, and only where the launcher's record of the run does not
  contradict that lifetime. A gap lowers every observation it shares an
  instant with. ([#120](https://github.com/CharmingGroot/pasu/issues/120))
- **`pasu-analyze replay`, unpublished.** Reads run record files and journals
  read-only and prints per-run relations as text or JSON. `pasu_journal::Reader`
  pages a journal by sequence number without reading or moving the consumer
  cursor. ([#120](https://github.com/CharmingGroot/pasu/issues/120),
  [#148](https://github.com/CharmingGroot/pasu/issues/148))
- **Journal hash chain.** Journal schema 2 links every record to the one
  before it. `pasu-analyze verify` reports the first changed, exchanged or
  removed record and exits with 1, and takes `--expect-head` to compare with a
  head kept outside the file. Retention is not reported. A schema 1 file is
  upgraded by a writer and its earlier rows stay outside the chain.
  ([#158](https://github.com/CharmingGroot/pasu/issues/158))
- **A replay checks the rows it reads.** `pasu_journal::Reader::snapshot`
  checks the chain and reads every row in one read transaction, and
  `pasu-analyze replay` reports the finding with `rows`, the number read
  with it. Before, a record committed between the check and the read was
  replayed under a check that had not seen it. A journal row that is no
  record is counted as rejected, and a locked journal fails the replay.
  ([#158](https://github.com/CharmingGroot/pasu/issues/158))
- **`pasu-integrity`, unpublished.** The hash chain format for run record
  files: a link per row over its exact bytes, a fixed-width companion file
  and the comparison of the two, with vectors computed apart from the code.
  `pasu-analyze verify --events` checks a pair, with `--expect-head`,
  `--anchor` and `--export-anchor` as for a journal; an anchor of one kind of
  chain is never accepted for the other. `pasu run --events` writes the
  companion file, one entry per record under a lock held for one row, and
  several runs share one chain.
  ([#158](https://github.com/CharmingGroot/pasu/issues/158))
- **Journal anchors.** `pasu-analyze verify --export-anchor` writes one point
  of the hash chain in a versioned text form, and `--anchor` compares a
  journal with an earlier one: it tells a rewrite, a removed or restored tail,
  retention and another store apart. Nothing is sent anywhere.
  ([#158](https://github.com/CharmingGroot/pasu/issues/158))
- **Approval requests have a key and a structured answer.** `pasu-core` adds
  `Approver::respond`, `ApprovalRequest`, `ApprovalResponse`, `ResponseKind`
  and `AuditSink::record_with` with `AuditContext`. Both new methods have
  defaults, so existing approvers and sinks compile and behave as before.
  ([#159](https://github.com/CharmingGroot/pasu/issues/159))
- **Approvers sign in with a token of their own.** `pasu-ui` adds `Approvers`,
  `Actor`, `approvers::issue`, `UiApprover::identified`, `AppState::answer`
  and `AppState::waiting`. `pasu-proxy` adds `--approvers <file>` and
  `--issue-approver <id>`. The registry keeps a SHA-256 digest of each token
  and is read again on every answer, so removing an entry takes effect
  without a restart. Decision records carry the approver's identifier.
  ([#159](https://github.com/CharmingGroot/pasu/issues/159))
- **Run timeline in the console.** `pasu-ui` shows one analysis report
  read-only at `/runs`: runs with their end and result as words, each
  action's run membership and cause with every candidate call, requests
  linked to nothing, approvals and collection gaps beside the runs, and
  whether the report carries an integrity check. Filter, order, page and the
  chosen row are kept in the address. `Timeline`, `router_with_views` and
  `serve_views` are new, and the demo shows two concurrent runs. A replay
  report gains `record_index`, the time and kind of each record by key.
  ([#149](https://github.com/CharmingGroot/pasu/issues/149))
- **A replay lists tool requests that name no call.** `unlinked_tool_requests`
  holds each one once, with its time and the reason `missing_call_id`, linked
  to no decision. `gaps` holds each collection gap with the interval its
  record gives. Both are left out when empty. `pasu_correlation::Analysis`
  gains `unlinked` and `gaps`.
  ([#149](https://github.com/CharmingGroot/pasu/issues/149))
- **`pasu-analyze replay --otlp-json`.** Reads tool executions from local
  OTLP/JSON trace export files as application claims of the fixed source
  `app.otlp`, with `--otlp-collected-unix-ns` for the collection time. A file
  over 16 MiB or files over 64 MiB together are refused before parsing.
  Repeats, conflicts, rejected and unsupported spans and malformed parts are
  counted apart, for all files and for each file by its path, and only over
  what the files held. A repeat between two files is counted for neither. A rejected tool execution or a malformed part makes
  the result incomplete. Checked
  against synthetic exports and against one real agent framework, whose
  instrumentations leave the call identifier off the tool span by default.
  ([#194](https://github.com/CharmingGroot/pasu/issues/194))
- **Approvals are stored and replayed.** `pasu-events` reads wire version 3,
  which adds `approval` to a decision: the request key, how the request
  ended, the verified approver and why an approval did not count. The
  journal sink writes it for the `ask` and its answer; other decisions stay
  version 2 and the four-field JSONL line is unchanged. `pasu_audit::Tee`
  passes the approval context on. `pasu-analyze replay` lists every request
  with its response, approver and outcome as separate fields, joined by
  request key only, and reports a key with two answers. A request and an
  answer that name different targets or call references are reported as a
  conflict and not listed as an approval. Replay counts four-field audit
  lines (`legacy`) apart from lines it could not read (`rejected`), is not
  `complete` when any were rejected, and marks a request with no answer
  whose answer may be among them. `pasu-events` refuses a record that says
  nobody was identified and names an approver.
  ([#159](https://github.com/CharmingGroot/pasu/issues/159))

## [0.3.0] - 2026-12-16

### Security

- **The approval UI answers only to whoever started it.** Any process that could
  reach its port could approve a pending `Ask` with one form post, and ids are
  sequential. The guarded agent can reach it: the kernel layer always passes
  loopback, so an allowed shell tool was enough to approve the agent's own
  calls, and on the dashboard to add an address to the kernel allowlist. Any web
  page the operator had open could do the same cross-site. Every UI request now
  needs a token generated at startup; the printed URL carries it once, after
  which it lives in a `SameSite=Strict`, `HttpOnly` cookie, and a state change
  whose `Origin` names another host is refused. `pasu_ui::router`, `serve` and
  `serve_all` take an `Access`; there is no unauthenticated form.

- **Tool calls in the OpenAI Responses API were not guarded at all.** The
  parser read Chat Completions only, and every field of that shape defaulted, so
  a Responses body parsed as "a completion with no tool calls". An agent on the
  Responses API — the default for OpenAI's own agent tooling — ran a
  `function_call`, `local_shell_call` or `custom_tool_call` under a `default:
  deny` policy. `output[]` items are now read, streamed and not; any `*_call`
  item the provider does not execute itself is a tool call, including types
  newer than this code. The same gap covered the deprecated `function_call`
  field of Chat Completions and Gemini's `streamGenerateContent` answered as a
  JSON array; both are read now.
- **A stream event the parser did not understand was skipped, and a tool call
  with it.** Several `data:` lines in one event — valid SSE — were read as
  separate JSON documents and dropped. Events are now framed as the SSE spec
  frames them, and data that is not JSON, or argument fragments that belong to
  no named call, make the stream unreadable instead of silently shorter.
- **OpenAI tool arguments reach the guard decoded.** They arrive as a JSON
  string the model wrote, escapes included; `\u002fetc` is `/etc` to the agent
  but not to a rule reading the raw string. Arguments that parse are
  re-serialized before the guard sees them, as Anthropic and Gemini arguments
  already were.

- **The proxy forwards only endpoints it can guard, and refuses what it cannot
  read.** Every path went upstream, and a completion response that did not parse
  was relayed unchecked — so a body in a shape the parser did not know carried
  its tool calls straight to the agent, and `/v1/files` or `/v1/embeddings`
  carried a prompt past every inspector. `WireFormat::route` now names each
  endpoint: a completion's response must parse or it is refused; token counting
  is screened but not parsed; model listing passes; anything else is refused
  before it leaves, unless the operator names it with `--passthrough-path`,
  which is announced at every start. With an inspector on, a prompt that cannot
  be read is refused rather than sent unread, and Responses API prompts
  (`input`, `instructions`, tool output) are read. Provider errors are relayed
  with their status and headers instead of being judged. The default `route`
  treats every path as a completion, so an out-of-tree format gets the strict
  reading.
- **The upstream is asked for an uncompressed body.** Client headers went
  upstream as sent, `Accept-Encoding: gzip` included, and a compressed response
  is bytes the parser cannot read. The proxy now sends `Accept-Encoding:
  identity`, drops hop-by-hop headers (including those a `Connection` header
  lists), and refuses a completion the provider compressed anyway: what was
  checked must be what the agent decodes.
- **Both directions are bounded.** axum's 2 MiB request default refused vision
  payloads and long contexts, and the response was buffered without limit — the
  read timeout is idle-only, so a stream that kept sending was buffered forever.
  `--max-request-bytes` (32 MiB) and `--max-response-bytes` (64 MiB) set both; a
  response over the cap is refused, not truncated.
- Update the TLS, URL, JSON and async dependencies in the workspace lockfile.
  Replace the archived YAML parser dependency with `yaml_serde` in the policy
  engine, dashboard and inspectors. Callers naming the error returned by
  `Ruleset::from_yaml` or `RulesetEngine::from_yaml` must use
  `yaml_serde::Error` in place of `serde_yaml::Error`.
  ([#134](https://github.com/CharmingGroot/pasu/issues/134))

### Breaking

- `pasu_core::EventKind` is `#[non_exhaustive]`. A `match` in another crate needs
  a wildcard arm, and a rule engine must deny there. `pasu-rules` denies a kind it
  does not support even when the policy default is `allow`.
  ([#139](https://github.com/CharmingGroot/pasu/issues/139))
- `pasu-ui` and `pasu-proxy` expose axum 0.8 routers. A host that merges them
  needs axum 0.8, where path parameters are written `{name}` instead of `:name`.
  ([#126](https://github.com/CharmingGroot/pasu/issues/126))
- `pasu_ui::router`, `serve` and `serve_all` take an `Access`. The judging fields
  of `pasu_proxy::ProxyState` moved into `Judge`, and an endpoint the provider
  format does not name is refused unless `--passthrough-path` lists it.
  ([#142](https://github.com/CharmingGroot/pasu/issues/142))

### Changed

- The console separates approvals, audit and egress, works with the keyboard and
  on narrow screens, and stops refreshing while a request is under review.
  ([#124](https://github.com/CharmingGroot/pasu/issues/124))

### Added

- **[`pasu-events`](crates/pasu-events/README.md)**, a versioned contract for
  security observations and for tying host activity to one sandbox run. It does
  not depend on the guard.
  ([#117](https://github.com/CharmingGroot/pasu/issues/117))
- **Nine packages for crates.io**, sharing one version: `pasu-core`,
  `pasu-events`, `pasu-pii-kr`, `pasu-rules`, `pasu-audit`, `pasu-ui`,
  `pasu-inspect-pii-kr`, `pasu-inspect-presidio` and `pasu-proxy`. The Linux
  packages stay on the container images.
  ([#126](https://github.com/CharmingGroot/pasu/issues/126))
- **The answer to an approval request is audited.** `Guard` recorded `ask` and
  never what the human decided. It now writes a second record, `allow` or `deny`,
  before returning the verdict. The four fields are unchanged, so an `Ask` takes
  two rows: exclude `ask` when counting final verdicts.
  ([#140](https://github.com/CharmingGroot/pasu/issues/140))
- **`integrations/skills/pasu-setup`** — an agent skill that switches pasu on:
  finds where the agent's traffic goes, picks the front-end, drafts the policy,
  and proves pasu is in the path with a probe that fails when it is not. It
  configures the guard and decides nothing.
- **The ext_proc server accepts `STREAMED` and `FULL_DUPLEX_STREAMED` bodies.**
  It refused them (500), and agentgateway defaults to full duplex while Envoy
  Gateway offers `Streamed`. pasu still sees the whole body before any of it
  goes on: under `STREAMED` each piece is answered by clearing it and the last
  one carries the whole body; under `FULL_DUPLEX_STREAMED` nothing is answered
  — the response headers included — until the body is whole, then it goes back
  in pieces of at most 64 KiB. `max_request_bytes` / `max_response_bytes`
  bound what is held. A body pasu does not judge streams through untouched.
  `NONE` and `BUFFERED_PARTIAL` are still refused for a route pasu judges, as
  is a held body that ends in trailers. Measured with Envoy 1.38: a streamed
  `shell` tool call is a clean 403 under full duplex and, under `STREAMED`,
  200 headers followed by a reset — the headers have left before the body is
  judged — with no tool-call byte reaching the client either way; a Korean RRN
  split across request pieces reached the provider in neither mode, and
  `--redact` delivered it redacted.
- **pasu plugs into Envoy and LiteLLM.** One judge — the same policy, audit
  stream and HITL — now answers three front-ends, chosen with `--frontend`:
  - `reverse` (the default, unchanged): agents point `base_url` at pasu.
  - `ext-proc`: an Envoy External Processing server, for Envoy, Envoy Gateway,
    agentgateway and anything else speaking `envoy.service.ext_proc.v3`.
    Refusals are `ImmediateResponse`s sent before the client sees a byte, which
    needs `BUFFERED` bodies: pasu reads the body modes Envoy reports and refuses
    (500) a completion it would never be shown, because with
    `response_body_mode: NONE` every tool call would pass unseen — verified
    against Envoy 1.37, where that setting let a denied call through until the
    check existed. A redacted prompt carries its new `content-length`; the
    upstream is asked for `identity` encoding.
  - `litellm`: LiteLLM's Generic Guardrail API. Prompts are screened and
    redacted (written back by position), proposed tool calls judged; history
    tool calls on a request are not. LiteLLM streams chunks while it consults a
    guardrail, so a streamed denied call reached the client before the block —
    measured with LiteLLM 1.91. `integrations/litellm/pasu_guardrail.py` holds
    a streamed completion until pasu has judged it; the same measurement then
    showed no chunk leaving. An optional shared key comes from
    `PASU_GUARDRAIL_API_KEY`.
  Examples and a coverage table are in `integrations/`. The `ext-proc` feature
  (on by default) pins `envoy-types` 0.7.3 and `tonic` 0.14.5, the last releases
  within the 1.86 MSRV.
- **agentgateway example.** `integrations/agentgateway/config.yaml`, verified
  against agentgateway 1.5.0: with `buffered` bodies a denied tool call —
  streamed or not — is a 403 before any byte reaches the client, and the same
  holds in its default `fullDuplexStreamed` mode now that pasu holds streamed
  bodies whole. A stopped pasu is a 500 under the default
  `failureMode: failClosed`; `failOpen` let a denied tool call through.
- **Envoy Gateway manifests, measured.** `integrations/envoy-gateway/` attaches
  pasu with an `EnvoyExtensionPolicy` (both bodies `Buffered`) and a
  `ClientTrafficPolicy` buffer limit — the 32 KiB default refused a 100 KiB
  prompt (413) and a 256 KiB completion (500). Verified on Envoy Gateway v1.9.2:
  a denied tool call, streamed or not, is refused before the client sees a
  byte; `/v1/embeddings` and an RRN prompt before the provider sees them; an
  unreachable pasu is a 500. Leaving out `processingMode` sends pasu nothing and lets everything
  through; the README says so.
- **An Envoy ext_proc E2E in CI** (`tests/e2e/envoy/run.sh`, job
  `Envoy ext_proc E2E`, Envoy pinned to 1.37.6). The Envoy behaviour above was
  checked by hand; it is now asserted on every run against a real Envoy and the
  production ruleset — passthrough, text and streamed text intact, shell tool
  calls (streamed or not) refused with no chunk delivered, unknown endpoints and
  Korean RRNs refused before the provider, redaction with a matching
  `content-length`, `identity` upstream, `response_body_mode: NONE` refused
  (500, `pasu_misconfigured`), and a stopped pasu answered with a 500.
  `STREAMED` and `FULL_DUPLEX_STREAMED` are run as well, against a provider that
  streams in paced events and a client that sends its prompt in pieces — the
  only way piece-by-piece holding is exercised. The mock records a request cut
  off mid-body, so "never reached the provider" counts bytes that did.
- **The proxy inspects requests, not only responses.** It forwarded every
  request untouched, so a prompt carrying whatever an agent had just read out of
  a file or a database row reached the provider unexamined. The kernel layer
  cannot cover that path — it must permit the provider's address or the agent
  cannot work, and past the handshake the payload is TLS — which makes the
  request body the only place the content is readable.
  ([#107](https://github.com/CharmingGroot/pasu/issues/107))
- **`pasu_core::Inspector`**, the plugin point for content checks. A scanner
  attaches without a layer changing. It returns **findings rather than
  verdicts**: what was found and where, leaving the layer to decide whether that
  means a refusal or, later, a redaction. An inspector that answered
  allow-or-deny would already have discarded the spans a redactor needs.
  `Finding` never carries the matched value.
- **`pasu-inspect-presidio`** — reads Presidio recognizer YAML as an
  `Inspector`. There is no interchange standard for PII rules, and this is not
  one; it reads the format people have already exported. Score, context words,
  Python-only regex and checksums do not survive the trip, and each is reported
  by name with its reason rather than dropped. Loading is fail-closed: a file
  containing anything unusable is an error, because an operator holding half a
  rule set and believing it whole is worse off than one who got an error.
  ([#96](https://github.com/CharmingGroot/pasu/issues/96))
- `pasu-pii-kr` is now reachable from the proxy behind `--block-pii-kr`. It
  existed, was tested, shipped rules — and was called by nothing.
- **Redaction** (`--redact`, `--block-rule`, `--redact-rule`): replace what was
  found and forward the rest, per rule rather than per filter. Blocking stays
  the default, because stopping is the safe answer for a rule nobody has decided
  about, and an explicit block beats an explicit redact — a contradiction in a
  security policy reads as the stricter option.

  **One-way.** No original is kept, so nothing can restore it and the proxy never
  becomes a store of the data it exists to stop from moving. Reversible
  substitution is a different security posture and deserves its own decision.
  The placeholder preserves neither length nor shape; a mask that did would leak
  the value it hid. ([#102](https://github.com/CharmingGroot/pasu/issues/102))

### Fixed

- **An ext_proc misconfiguration is no longer reported as a policy block.**
  The 500 for a data plane that would never show pasu a body carried
  `pasu_policy_block`, so an alert on blocks fired on a configuration error
  and a dashboard of blocks hid one. It is `pasu_misconfigured` now, and it
  names every wrong body mode in the Envoy, Envoy Gateway and agentgateway
  spellings.
- **A redacted request no longer overwrites text in other messages.** Findings
  from every message were pooled and each message was redacted with all of
  them, so a span found in one message replaced the bytes at the same offset in
  every other. Each text is now redacted with its own findings.
- **No binary could print its own help.** `--help` answered `error: unexpected
  argument found`. clap's `help` and `usage` are default features and the
  workspace turns defaults off, naming only `std`, so `--help` was not a flag at
  all. Every flag these binaries have is documented only there, which made the
  answer to "what can this do" be "read the source". `error-context` came with
  the fix, so a missing required argument now names which one. All three
  binaries carry a test for it.
  ([#97](https://github.com/CharmingGroot/pasu/issues/97))

### Known gaps

- **Detection is regex and checksums.** No NER model runs — a path executing per
  message cannot afford one — so PII without a pattern, such as a person's name,
  is not caught.
- Content inspection sees only request shapes the proxy parses. With an
  inspector on, a body that does not parse is refused; a path named with
  `--passthrough-path` is forwarded uninspected by the operator's choice.

## [0.2.0] - 2026-08-26

Hardening release. A cross-cutting audit — walking each concern across every
crate rather than each crate on its own — found that the enforcing layer kept no
audit trail, that the proxy had no upstream timeout, and that none of the
binaries handled SIGTERM. Those are fixed here, along with the metadata that was
blocking a crates.io publish. One new crate, `pasu-pii-kr`, also lands.

### Breaking

- `GuardConfig` gained an `audit` field. Struct-literal construction needs the
  new field (pass `None` to keep the previous behaviour, where the kernel blocks
  silently).
- **MSRV is now 1.86**, declared and checked in CI.

### Changed
- **SIGTERM is handled, and the HTTP servers shut down gracefully.** Containers
  and systemd send SIGTERM, then SIGKILL after a grace period; waiting only on
  SIGINT meant the eBPF program was never detached through the normal path. The
  proxy and UI servers now finish in-flight requests before closing instead of
  cutting them off.
- **Lints hold the line that discipline used to.** `forbid(unsafe_code)` on every
  crate that does not need it (the eBPF stack and one documented `pre_exec` call
  in `pasu-cli` are the exceptions), `warn(missing_docs)` on the public
  libraries, and an MSRV job that builds with the declared toolchain. Each of
  these caught something real while being added.
- **Release images build on native runners.** Each architecture is built on its
  own runner (`ubuntu-latest` for amd64, `ubuntu-24.04-arm` for arm64) and the
  results are stitched into one multi-arch tag by digest. Previously arm64 was
  emulated with QEMU, which was slow enough to matter — the v0.1.0 release took
  31 minutes for `pasu-proxy` and 39 for `pasu-egress`, most of it spent
  compiling `bpf-linker` from source under emulation.

### Added
- **The kernel layer now records what it blocks.** Until now the enforcing layer
  blocked silently while the cooperative layer (the proxy) kept a full audit
  trail — an operator could not answer "why did that not go out?" from the logs.
  The eBPF program publishes each drop (destination, protocol, port) through a
  ring buffer, and the control plane turns it into the same `AuditRecord` the
  proxy emits. Drops happen per packet, so repeats are **suppressed in the
  kernel**: an LRU map holds the last report time per destination and only one
  event per five-second window is published, carrying the count of the ones it
  swallowed. `pasu-egress`, `pasu-daemon` and `pasu-cli` all write through
  `pasu-audit`'s `JsonlSink`, so the format matches the proxy's.
- **Upstream timeouts on the proxy.** Without them an unresponsive provider held
  a request open forever and connections piled up. A *total* timeout would cut
  off long generations, so the limits are split: `--connect-timeout-secs`
  (default 10) for the handshake and `--read-timeout-secs` (default 120) as an
  idle timeout between reads — a stream that keeps sending never trips it.
- **A round-trip test for human-in-the-loop approval.** The proxy and the UI each
  had their own tests, but nothing covered the seam: `ask` → the UI queue → a
  person decides → the request proceeds or is blocked. Four cases now do,
  including "nobody decides" (fails closed) and "an allowed tool never reaches
  the queue".
- **`pasu-pii-kr` — Korean PII blocking filter** (new crate). Detects resident
  registration numbers, business registration numbers, card numbers and mobile
  numbers in text bound for an LLM, and returns an allow/deny verdict. Regex
  finds candidates; **checksums and date validity confirm them**, which removes
  the false positives a regex-only approach produces. Only the backtracking-free
  `regex` crate is used, so user-supplied rules cannot stall the process (ReDoS).
  Default rules are embedded (works with no config) and can be replaced or
  extended with YAML — `rules/user/` is evaluated before `rules/default/`, so
  exceptions are just `action: allow`. The crate depends on no other pasu crate
  and is usable standalone; its minimal build has exactly one direct dependency
  and CI enforces that budget. Checked by a dedicated pipeline
  (`.github/workflows/pii.yml`), separate from the eBPF jobs.
  Measured (Apple M4): 0.14 µs for a short prompt, 15.6 µs for 20 KB.

## [0.1.0] - 2026-07-22

First tagged release — the two-layer guard (LLM-API proxy + eBPF kernel egress)
with policy, HITL UI, audit, containers, and verified deploy paths.

### Added
- **Podman deployment notes (verified)** — `docs/deployment.md` documents running
  the eBPF egress guard under Podman (cgroup-v2-native, daemonless), **verified on
  Lima** (Ubuntu 24.04, kernel 6.8, Podman 4.9.3): rootful/privileged self-guard
  (default cgroupns) and sidecar (`--cgroupns host` + the target's dedicated cgroup
  path) both enforce the allowlist in the kernel with host egress intact. Documents
  the anti-pattern proven along the way — `--cgroupns host` on a `/sys/fs/cgroup`
  attach cuts the *host's* egress — and why rootless Podman only fits the
  cooperative proxy layer.
- **`AGENTS.md` + `.github/skills/`** — a vendor-neutral orientation guide for
  coding agents and new contributors (build/test, crate map, working rules,
  deferring to CLAUDE.md as the binding authority), plus step-by-step task
  recipes for repeatable changes (`add-llm-provider`, `add-audit-sink`).
- **Layered policy: `default/` + `user/`** — `pasu-rules` gains `Ruleset::from_dir`
  (loads `*.yaml` in a directory, sorted by filename — the `rules.d`/`sudoers.d`
  convention) and `Ruleset::layered` (a user overlay whose rules take precedence,
  default merged deny-wins). `pasu-daemon --policy-dir <dir>` loads
  `<dir>/default/` (project-shipped, overwritten on upgrade) under `<dir>/user/`
  (customization, preserved) so upgrades never clobber user rules. `--policy
  <file>` still works; the two are mutually exclusive.
- **IPv6 kernel egress filtering** — the eBPF guard now enforces default-deny on
  IPv6 too (new `ALLOW6` map, v6 destination parsing), closing the bypass where
  a tool could exfiltrate over IPv6. Loopback (`::1`) and infrastructure prefixes
  (link-local `fe80::/10`, multicast `ff00::/8`) always pass. `allow`/`allow-domain`,
  the admin socket, and policy lowering all accept v4 and v6.
- **Proxy parse benchmarks + evidence-backed metrics** — criterion
  micro-benchmarks for the per-response guard cost (`extract` per provider +
  SSE reassembly) alongside the existing policy bench; the README metrics
  section now embeds `docs/metrics.svg` (measured overhead on a log scale +
  a claims↔evidence matrix mapping every README claim to its test tier).
- **HITL approval UI wired into `pasu-proxy`** — run the proxy with `--ui <addr>`
  to serve the pasu-ui approval queue (`/`) and audit view (`/audit`); a
  `Verdict::Ask` now awaits a browser approve/deny instead of failing closed.
  Decisions fan out to both stderr JSONL and the UI feed.
- **Anthropic & Gemini response parsing in `pasu-proxy`** — the tool-call guard
  now understands all three provider wire formats (OpenAI Chat Completions,
  Anthropic Messages, Gemini `generateContent`), covering effectively every SDK.
  Select with `--provider {openai,anthropic,gemini}`.
- **Streaming (SSE) tool-call inspection** — tool calls split across SSE deltas
  (OpenAI `delta.tool_calls`, Anthropic `input_json_delta`, Gemini per-chunk
  `functionCall`) are reassembled and judged by the same policy. The full stream
  is buffered before relay (incremental relay is future work), closing the gap
  where streaming responses passed through unguarded.
- **One policy file for both layers** — `pasu-daemon --policy rules.yaml` lowers
  the same ruleset the proxy evaluates into the kernel egress allowlist
  (IPv4 → static, exact host → DNS-resolved, `.suffix` → reported as
  cooperative-layer-only, `default: allow` → refused fail-closed).
- **Control-plane admin socket** — `pasu-egress --admin-socket` exposes
  `status` / `allow <ip>` / `deny <ip>` for live inspection and edits.
- **Egress dashboard UI** (`/egress`) — kernel filter coverage, live allowlist
  add/remove, and a read-only policy view (per-rule verdict + tool/host guard).
- **Containerization** — `deploy/Dockerfile`, a self-guard demo, a sidecar
  `docker-compose.yml`, Kubernetes sidecar/DaemonSet examples, and a **Helm
  chart** (`deploy/helm/pasu-egress`).
- **Release pipeline** — multi-arch (amd64 + arm64) GHCR image on version tags.
- **Supply-chain gate** — `cargo-deny` CI (advisories · licenses · sources).
- `examples/ui_demo` to run the UI against a mock guard with no kernel.
- README: dependency-pin table, container/Helm quickstart.

### Fixed
- **Container builds now work on Podman** (surfaced verifying the Podman notes):
  the `deploy/Dockerfile` and `deploy/proxy/Dockerfile` base images and the
  compose `curl` image are now fully-qualified (`docker.io/library/...`), so they
  resolve under Podman's stricter short-name policy (Docker is unaffected); and a
  `.dockerignore` excludes `target/` etc. so the build context is no longer the
  whole 6.6 GB tree.
- `pasu-ebpf` was missing a `license` field; `pasu-egress` was missing the
  `io-util`/`sync` tokio features (surfaced by a clean build).
