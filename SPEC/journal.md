# SQLite replay

Use a dedicated local database in a private directory, one writer and one
consumer. The host runs blocking calls outside the decision path. Open only
trusted paths. The file is plaintext. The host supplies opaque evidence IDs.

1. Validate observations. Append in a transaction keyed by (source, id).
   Equal canonical records are duplicates. Report conflicts without replacing
   data. Reuse of expired identities cannot be detected after eviction.
2. Choose a positive row limit. Opening with a lower limit immediately evicts
   older rows. This bounds retained records, not allocated file bytes. SQLite
   can retain unused pages. A busy writer times out after 50 ms.
3. Replay 1–256 records after the last durable cursor. Report any missing
   prefix before processing the page. Persist explicit gap records when
   available. Acknowledge only after processing. Repeat unacknowledged work
   after restart. Consumers must tolerate at-least-once delivery.
4. A second process reads through `Reader`. It opens the file read-only,
   creates and trims nothing, and pages by sequence number without reading
   or moving the consumer cursor. Evicted rows are reported as missing.
5. Treat storage errors as unknown coverage. Report write failures outside
   the failed database. The journal cannot measure losses before ingestion.

## SQLite compatibility

Keep the workspace Rust 1.86 minimum. Both lockfiles select the bundled
SQLite 3.54.1 source through `sqlite` 0.37.4. Before opening a file, reject
linked SQLite versions below 3.54.0 because of
[RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459.html).
Check the runtime version even when dependency scans pass. Keep schema 1
readable, require valid UTF-8 and validate complete records before replay.
Storage errors in this unpublished draft wrap `sqlite::Error`.

## Hash chain

Schema 2 adds a hash chain, so that a change made to the file after a record
was written can be found. Tracked in
[#158](https://github.com/CharmingGroot/pasu/issues/158).

- Each row stores a link: SHA-256 over the domain `pasu-journal-chain-v1` and
  a zero byte, the link before it, the sequence number as eight big-endian
  bytes, and the body exactly as stored. The body is not normalized again.
  A change to what a link covers needs a new domain and a new schema version.
- The first link of a file follows SHA-256 of the domain and a random 16-byte
  store identifier, which is set when the chain starts and names the file.
- Retention moves the start of the chain to the newest row it removes and
  keeps that row's link. What remains verifies from there. A row removed any
  other way leaves a sequence number without a record.
- `Reader::verify` reads the file and reports the first of: a record or link
  that is not what was written, including two records that were exchanged or
  renumbered, or sequence numbers whose records are gone, including a removed
  tail that SQLite's own counter still remembers. Otherwise it returns the
  head: the link of the newest record.
- A writer upgrades a schema 1 file on open. Rows already present stay
  outside the chain and are counted apart. A reader upgrades nothing and
  reports that a schema 1 file has no chain.
- An intact chain says the file was not changed in a way the chain covers.
  It does not say the records were true when written, and it raises no
  evidence level.

What the chain cannot show without a head kept elsewhere: whoever can write
the file can rewrite every link, or remove the newest rows and reset SQLite's
counter. Keep the head outside the reach of the guarded command and of the
guard's own file permissions, and pass it back to the check.

```sh
pasu-analyze verify --journal journal.db
pasu-analyze verify --journal journal.db --expect-head <hex>
```

The command exits with 1 for a finding or a different head, and prints the
first sequence number concerned. `pasu-analyze replay` reports the same check
under `integrity`, apart from every relation.

Not decided: signing the head, where a signing key would live, and how the
head is exported during a run. A key readable by the guard process protects
nothing against that process. Run record files written by `pasu run --events`
have no chain yet.

## Offline audit import

Use an immutable JSONL snapshot and an opaque batch ID (1–64 ASCII letters,
digits, hyphens or underscores). Run the importer in a private directory with
a trusted database path. Choose the same row limit as the live writer. Stop
the writer before importing. Keep the original file for evidence.

```bash
cargo run --locked -p pasu-journal --example import_audit -- journal.db audit.jsonl batch01 10000
```

- Input must contain only four-field guard decisions. Limit each row to
  64 KiB and the file to 64 MiB. Split larger snapshots into distinct batches.
- The importer reserves the source prefix `legacy:`. It stores the batch,
  line number, verdict and SHA-256 digest of the row without line terminators.
  Treat the digest as sensitive. The database cannot recover the original
  layer, subject or reason. Never supply secrets in batch names.
- Replay distinguishes `Record::Legacy` from `Record::Observation`. Historical
  decisions have no run identity or timestamp. Keep them out of host attribution.
- Each batch commits atomically. Invalid input, read failures, insufficient
  space and conflicting content trigger rollback. Use `open_for_import` to
  avoid eviction on open. Exact retries are idempotent while all rows remain.
  After complete eviction the same batch is treated as new.

## Background delivery

Call `Journal::worker` with a capacity between 1 and 4096. Submit validated
observations using `submit`. Expose `stats` independently of SQLite. Failed
writes and rejected submissions indicate unknown coverage. Drain via `finish`
on shutdown outside the decision path. Counters are volatile and successful
queue insertion does not imply a durable write. No default build requires SQLite.

## Guard decisions

`pasu-audit` with the `journal` feature provides `JournalSink`, an `AuditSink`
that stamps each decision with the time and submits it to a worker. Build
`pasu-proxy` with its `journal` feature and pass `--journal <path>` to use it.
`pasu run` and `pasu-daemon` take the same option with their `journal` feature and store kernel drops.

- The record holds the verdict, the time, the tool name or destination and the
  SHA-256 of the four-field JSONL line. The reason is left out. Join on the
  digest with a JSONL sink to recover it.
- A decision about a tool call the provider identified carries `cause` with
  source `gen_ai.tool.call` and that identifier, the reference a tool request
  read from a GenAI span has.
- A lost record never changes a verdict. The next accepted record follows a
  `gap` record whose evidence is `lost:<count>`.
- An approval takes two decision records, `ask` and the answer.
- One database takes one writer. Give each guard process its own file.

Run `cargo test --locked --manifest-path SPEC/guard-replay/Cargo.toml` to
check real guard decisions with a full and disconnected test handoff. This
test-only application keeps the two contract packages independent.
