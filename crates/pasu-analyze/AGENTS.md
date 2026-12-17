# pasu-analyze

Read [the workspace rules](../../AGENTS.md) and
[the evidence levels](../../SPEC/observation.md#evidence-levels). This program
wires `pasu-journal`, `pasu-observe`, `pasu-integrity` and `pasu-correlation`. No guard package depends on it,
and it depends on no guard package.

Inputs are read-only. Never open a journal for writing, never move a consumer
cursor and never create a missing file. A relation is printed with its level,
its reason and its evidence, and an incomplete result says so. An OTLP/JSON
file is application input: bound its size before parsing, give its records the
fixed source, take the collection time from the operator and never print its
content in an error. Run `cargo test --locked -p pasu-analyze`.
