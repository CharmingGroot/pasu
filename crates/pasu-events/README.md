# pasu-events

Decode versioned security observations and associate host activity with a
sandbox lifetime. Requires Rust 1.86. Uses serde and serde_json. Runs without
a guard, database, collector or kernel privileges.

```rust
use pasu_events::{Event, Kind};

let record = r#"{"version":2,"source":"agent","id":"request-8","evidence":"log:8",
    "occurred":{"clock":"unix","ns":100,"precision_ns":1},
    "collected":{"clock":"unix","ns":110,"precision_ns":1},
    "quality":"observed","kind":"tool_request","claimed_run":"a",
    "target":{"tool":"read_file"}}"#;
let event = Event::from_application(record)?;
assert_eq!(event.kind, Kind::ToolRequest);
assert!(event.scope.is_none());
# Ok::<(), pasu_events::Error>(())
```

1. Bind the source namespace at ingestion. Use `Event::from_application` for
   application records. The adapter must authenticate all host and launcher
   sources before using `Event::decode` or `Run::from_launcher`.
2. Pass all relevant launcher lifetimes to `attribute`. A unique matching
   scope and complete time interval can confirm a run association. A missing
   end limits the result to a candidate. Tool causality requires further evidence.
3. Store references in `evidence`. Exclude prompts, tool input and credentials.
   Report gaps explicitly. The library performs no collection or enforcement.

4. A `decision` of wire version 3 may carry `approval`: the guard's request
   key, how the request ended and the approver the approval server verified.
   `Event::from_application` removes it. Join an `ask` to its answer by
   `request_id`, never by the call identifier in `cause`.

Use `cargo run -p pasu-events --example replay` with JSONL on stdin. The example
recognizes legacy four-field guard decisions and leaves them unattributed.
