# Run record file chain

Decision [#158](https://github.com/CharmingGroot/pasu/issues/158): a run
record file written by `pasu run --events` gets a hash chain, kept in a
companion file. The format lives in the internal package
[pasu-integrity](../crates/pasu-integrity/AGENTS.md). The journal's chain is
[another one](journal.md) and the two never verify each other.

`pasu run --events` writes a pair and `pasu-analyze verify --events` checks
one.

## Pair

- A record file `FILE` and its companion `FILE.chain` are one pair.
- A row is one line of the record file, its line feed included. Rows are
  linked as the bytes they are: nothing is decoded, re-encoded or normalized.
  A carriage return is a byte of the row.
- A pair has a generation: 16 bytes from the operating system's random
  source, made once when the pair is created. It is not the run identifier,
  and one file may hold many runs.
- Rows are numbered from 1. An empty pair has no row and the number 0.

## Links

All integers are unsigned 64-bit big-endian. `‖` is concatenation.

```text
domain     = "pasu-run-jsonl-chain-v1"                      23 bytes, ASCII
start      = SHA-256(domain ‖ 0x00 ‖ generation)
link(n)    = SHA-256(domain ‖ 0x00 ‖ generation ‖ n ‖ link(n-1) ‖ length ‖ row)
link(0)    = start
```

- `length` is the number of bytes in `row`, line feed included. A row longer
  than 65537 bytes, which is one maximal record and its line feed, is not
  linked.
- The head of a pair is the link of its last row, or `start` when it has none.
- A link binds the kind of chain, the pair, the row's number, everything
  before it and the row's exact bytes. Moving a row boundary, exchanging two
  rows or copying rows into another pair all change it.

## Companion file

ASCII, fixed widths, no other form accepted.

```text
pasu-run-jsonl-chain v1\n                                   24 bytes
generation <32 lowercase hexadecimal>\n                     44 bytes
<n: 20 decimal digits> <end: 20 decimal digits> <link: 64 lowercase hexadecimal>\n
```

- The header is 68 bytes. Each entry is 107 bytes, so entry `n` starts at
  byte 68 + 107 × (n − 1) and a writer reads the last one without reading
  the rest.
- `end` is the offset in the record file just past the row's line feed. It
  grows with every entry.
- A reader refuses the whole file for a header of another form, bytes that
  are not a whole number of entries, a digit or letter out of place, a
  number out of sequence or an offset that does not grow. It reads nothing
  in part and repairs nothing.

## Comparison

| Finding | Meaning |
| --- | --- |
| `intact` | Every row has its entry and every link matches |
| `unchained` | No companion file. Rows can be read; nothing can be checked |
| `malformed` | The companion file is not one, with the reason |
| `altered` at `n` | Row `n` is not the row its link was made for |
| `data_ahead` | The record file goes on past the last entry: a writer stopped between the two files, or rows were added outside the chain. Says whether the surplus ends in a line feed |
| `companion_ahead` from `n` | Entries describe rows the record file does not hold: its end was removed, or the companion was written ahead |

Every finding but `unchained` and a header that does not parse also gives the
last row whose link matches, the offset through which rows are verified and
the link there. `data_ahead` and `companion_ahead` are different states and
are never merged into one.

## Writing a pair

`pasu run --events FILE` appends its records to `FILE` and one entry per
record to `FILE.chain`. Several runs may write to one file, at once or one
after another.

- What a run does at its start depends on the two files alone:

  | Record file | Companion | The run |
  | --- | --- | --- |
  | Missing | Missing | Creates both: a new generation, a companion with only its header |
  | Empty | Missing | The same |
  | Empty | Header only | Continues the pair. Nobody wrote to it yet |
  | Rows | Verifies | Continues the pair |
  | Rows | Missing | Refused |
  | Missing | Present, also when it is only a header | Refused. Nothing is created |
  | Any | Does not verify | Refused |

  Both files are created for their owner alone. Runs that start together on
  a new path share the pair one of them makes. A run that found no record
  file and then finds a companion looks for the record file once more,
  without creating it: another run may have made the pair in between, and
  that pair is then verified and joined. A record file that cannot be opened
  for another reason than being absent is an error of its own.
- **A record file with rows and no companion is not appended to.** The run is
  refused before its command starts, and neither file is created or changed.
  The same holds for a companion without its record file and for any pair
  that does not verify: a row with no entry, a row that was not finished, a
  changed row, a cut or malformed companion. Nothing is repaired, and a
  refused run removes no file, whoever made it. A companion with no record
  file is refused before a record file is made: its header alone would
  verify against a new, empty one.
- To go on recording, keep the old files as they are and give `--events` a
  new path. `pasu-analyze verify --events` says how far the old rows verify.
  A file written before companions existed stays readable and is reported
  as `unchained`. Start a new path only once every run writing to the old
  one has ended.
- A lock on the record file is held for creating the pair and for one row at
  a time, never for a whole run. Under it a writer first reads what other
  runs appended since its own last row and checks that it continues the
  chain, then appends. It does not read the whole file again. A file that
  is shorter than the writer's own last row lost bytes the writer had
  confirmed: the run stops before it appends, whether the record file, the
  companion or both were shortened, and also when what is left verifies on
  its own.
- The lock is kept by the runs that take it. A program that changes a file
  without it is not kept out, and nothing here can keep it out. What holds
  against such a change:

  | When the file was changed | The run |
  | --- | --- |
  | Before the writer checked it | Appends nothing to either file and stops |
  | Between the check and the write of a row | Has written that one row. It looks at where the file ends after the write, writes no entry for the row, and stops |
  | Between the row and its entry | Writes no entry when the companion changed. When the record file changed, the entry that was on its way may be written: the writer looks at the record file again after the entry and stops |
  | After the last look of an append | Not seen by that append. The next append of this run finds it, if there is one. Otherwise only `verify` does |

  In the first three cases the run says so once, writes nothing more, and
  the command runs on with its own exit status. One row or one entry that
  was on its way may be left, and is not removed: nothing is repaired.

  What this does not give:

  - The two files are not changed as one. A change between two looks is
    found at the next look, not before.
  - A change after a run's last append is not found by that run.
  - A change that keeps every length and alters bytes the writer had
    confirmed is found by `verify`, and not by the writer.
  - `verify` without an anchor from outside compares the two files with
    each other. Both files cut back together to an earlier state that
    matched still match. Only an anchor exported earlier shows that rows
    are missing.
- The row is written and synced before its entry. A writer that stops
  between the two leaves a row without an entry: `data_ahead`, with the last
  chained row and the surplus told apart. An entry never precedes its row.
- When the first record cannot be written the command is not started. When
  the pair stops matching or a write fails during a run, that run writes no
  more to either file and says so once on standard error. Such a run has no
  end record. The guard's verdicts and the command's exit status are
  unaffected, and the command runs to its end.

## Checking a pair

`pasu-analyze verify --events FILE` reads `FILE` and `FILE.chain`, read-only,
and exits with 0 only for an intact pair. `verify` takes `--events` or
`--journal`, never both.

- **The pair is read while nothing writes to it, or the check says so.** A
  writer appends to the record file first and to the companion second, so a
  reader between the two would see a row outside the chain. The size and the
  modification time of both files are taken before and after reading, and
  the pair is read again when they differ, three times at most. A pair that
  never holds still is reported as `stable: false`: nothing is confirmed, and
  nothing is called damaged. A change that leaves size and time as they were
  is not noticed by this.
- `unchained` fails the check. So does every other finding but `intact`.
- `rows`, `end` and `bytes` say how far the rows verify and how long the
  record file is, whatever the finding.
- `--expect-head` compares the head with one kept elsewhere.
- `--export-anchor` writes an [anchor](journal.md) with medium `run-jsonl`,
  this chain's domain and the generation as the store. It is written only
  for a pair that passed, and never over an existing file.
- An anchor of this chain has one form, and no other is taken for a pair:
  medium `run-jsonl`, this chain's domain, the pair's generation as the
  store, `origin-seq` 0 with the start link as `origin-link`, and
  `unchained` 0. A run record file has no row outside its chain, so an
  anchor that counts one was not issued for it. A journal's anchor keeps its
  own rules, including rows written before its chain existed.
- `--anchor` compares the pair with an earlier anchor. An anchor of a
  journal, of another domain or of another generation is `other_store` and
  fails: the two kinds of chain do not vouch for each other. `matches` says
  through which row the pair is tied to the anchor and how many rows after
  it are checked against nothing outside the pair. `ahead` means rows the
  anchor covers are gone, and `conflict` that the pair was rewritten. An
  anchor in any other form than the one above is `other_store`. Whatever is
  not `matches` fails the check and no new anchor is written. For a pair
  that did not hold still the comparison is not made: `not_compared`.

Three ranges are kept apart: rows that verify inside the pair, rows an
anchor ties to an earlier state, and rows after the anchor.

## What it does not show

- Someone who can write both files can rewrite both. An intact pair shows
  that the rows are the ones the links were made for, and nothing about who
  made them. An [anchor](journal.md) kept where the writer cannot reach is
  what ties a pair to an earlier state.
- Removing the same number of rows from the end of both files leaves an
  intact pair. Only an anchor taken before shows it.
- Nothing after the last anchor is tied to anything outside the pair.

## Fixed vectors

[`vectors/run-jsonl-chain.json`](vectors/run-jsonl-chain.json) holds one pair
of four rows, an empty pair and the first link under another generation. The
values were computed with Python's `hashlib`, apart from the implementation.
`python3 -B SPEC/test_integrity.py -v` recomputes them from this page, and
`cargo test --locked -p pasu-integrity` checks the implementation against
them. A change to anything above needs a new domain string and new vectors.
