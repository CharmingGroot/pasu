# pasu-journal

A bounded SQLite store for [`pasu-events`](https://crates.io/crates/pasu-events)
records. One process appends, one consumer replays from a cursor that survives
a restart. SQLite 3.54.1 is compiled in. Requires Rust 1.86 and a C compiler.

```rust
use pasu_events::Event;
use pasu_journal::{Journal, Record, Write};

let event = Event::decode(
    r#"{"version":1,"source":"guard","id":"1","evidence":"ref:1",
    "occurred":{"clock":"unix","ns":100,"precision_ns":1},
    "collected":{"clock":"unix","ns":110,"precision_ns":1},
    "quality":"observed","kind":"decision","verdict":"deny"}"#,
)?;

// Keep at most 10 000 records. The oldest are removed first.
let mut journal = Journal::open(":memory:", 10_000)?;
assert_eq!(journal.append(&event)?, Write::Stored(1));
assert_eq!(journal.append(&event)?, Write::Duplicate(1));

let page = journal.replay(100)?;
assert_eq!(page.missing, 0);
for (sequence, record) in page.records {
    if let Record::Observation(event) = record {
        println!("{sequence}: {:?}", event.kind);
    }
    journal.ack(sequence)?;
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

- A record is identified by its source and id. The same record twice is a
  duplicate. The same identity with different content is a conflict and is
  never overwritten.
- `replay` does not move the cursor. Call `ack` after processing. A consumer
  that stops before `ack` sees the same records again.
- `Page::missing` counts records the row limit removed before they were
  acknowledged.
- `Journal::worker` moves writes to a background thread. `submit` never waits
  for the disk, and its counters report rejected and failed writes.
- The database is plaintext. Keep it in a private directory.

See the [storage limits](https://github.com/CharmingGroot/pasu/blob/main/SPEC/journal.md)
for retention, import of older audit files and failure handling.

## License

Apache-2.0
