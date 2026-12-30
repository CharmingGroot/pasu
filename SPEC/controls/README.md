# Attribution controls

Synthetic records for [#166](https://github.com/CharmingGroot/pasu/issues/166).
They test the [evidence levels](../observation.md#evidence-levels): an
analysis must confirm run membership where the records allow it and must not
confirm a tool call as the cause of an action where they do not.

- `inputs/` holds what an analysis receives: a description and `pasu-events`
  version 2 records. Nothing else is passed to an analysis.
- `answers/` holds what the scorer uses. `actions` is the expected finding for
  each file open and connection attempt. `answer_keys` lists who really acted.
  Several keys for one input mean the records are the same whoever acted, so
  the expected cause is a candidate under every key.

| Source in the records | Party | Trusted for |
| --- | --- | --- |
| `pasu.run` | Launcher | Run lifetimes |
| `pasu.ebpf` | Kernel reader | Process, file and connection records, and gaps |
| `pasu-proxy` | Guard | Decisions |
| `app.otlp` | Application | Nothing. Its run and call identifiers are claims |
| `pasu.broker` | Tool executor broker | Worker lifetimes. Provisional until [#167](https://github.com/CharmingGroot/pasu/issues/167) decides the record form |

A call is written as `run/call`, since a call identifier is not unique across
runs. Controls named `positive-` are scored for what must be confirmed.

```sh
python3 SPEC/test_controls.py
cargo test --locked -p pasu-observe --test controls
cargo test --locked -p pasu-correlation --test controls
```

[`v4/`](v4) holds controls with records of contract version 4, where a
named host collector states [run and target evidence](../evidence-axes.md)
apart. `expected-v0.5.json` fixes the levels of the controls above under
`pasu-correlation/2`, and `expected-v0.6.json` those of `v4/` under
`pasu-correlation/3`. `cargo test --locked -p pasu-correlation --test axes`
replays both.

`scorer.rs` is included by both tests. In `pasu-observe` it scores the rules
of the specification written out plainly, which confirm 11 run memberships and
misattribute no call, and an analysis that names the nearest approval in
time, which fails. In `pasu-correlation` it scores the package against the
same files.
