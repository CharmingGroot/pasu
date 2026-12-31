# pasu-audit

Audit sinks for [`pasu-core`](https://crates.io/crates/pasu-core). Attach one to
a `Guard` to record its decisions. Requires Rust 1.86.

| Sink | Destination |
| --- | --- |
| `JsonlSink` | One JSON object per line, to stderr or any `Write` |
| `MemorySink` | A list in memory, for tests |
| `OtelSink` | One OpenTelemetry span per record over OTLP/HTTP, with the `otel` feature |

```rust
use pasu_audit::JsonlSink;
use pasu_core::{AuditRecord, AuditSink, Event, EventKind, Verdict};

let event = Event {
    kind: EventKind::ToolCall {
        name: "delete_file".into(),
        input: "{}".into(),
    },
};
let sink = JsonlSink::new(Vec::new());
sink.record(&AuditRecord::new(
    "my-agent",
    &event,
    &Verdict::Deny("destructive".into()),
));

let line = String::from_utf8(sink.into_inner())?;
assert_eq!(
    line.trim_end(),
    r#"{"layer":"my-agent","subject":"delete_file","verdict":"deny","reason":"destructive"}"#
);
# Ok::<(), Box<dyn std::error::Error>>(())
```

- A record names the tool or `host:port`. Tool arguments are excluded.
- A request held for approval takes two records, `ask` and then the answer.
- Writing is best effort. A full disk or an unreachable collector never changes
  a verdict, so a missing record does not prove that nothing happened.

## License

Apache-2.0
