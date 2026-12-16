//! What a pair that no longer matches is reported as.

use pasu_integrity::{
    header, link, start, verify, Companion, Entry, Finding, Generation, Malformed, Position,
    RowError, ENTRY_BYTES, HEADER_BYTES, MAX_ROW_BYTES,
};

const GENERATION: Generation = Generation([7; 16]);

/// A pair written row by row, as a writer does.
fn pair(rows: &[&[u8]]) -> (Vec<u8>, Vec<u8>) {
    let (mut data, mut companion) = (Vec::new(), header(&GENERATION));
    let mut at = Position::new(GENERATION);
    for row in rows {
        let (entry, next) = at.append(row).unwrap();
        data.extend_from_slice(row);
        companion.extend(entry.encode());
        at = next;
    }
    (data, companion)
}

fn three() -> (Vec<u8>, Vec<u8>) {
    pair(&[b"{\"n\":1}\n", b"{\"n\":2}\n", b"{\"n\":3}\n"])
}

fn finding(data: &[u8], companion: &[u8]) -> Finding {
    verify(data, Some(companion)).finding
}

#[test]
fn a_written_pair_is_intact_and_an_empty_one_too() {
    let (data, companion) = three();
    let report = verify(&data, Some(&companion));
    assert_eq!(report.finding, Finding::Intact);
    assert_eq!((report.verified, report.end), (3, data.len() as u64));
    let (data, companion) = pair(&[]);
    let report = verify(&data, Some(&companion));
    assert_eq!((report.finding, report.verified), (Finding::Intact, 0));
    assert_eq!(report.head, Some(start(&GENERATION)));
}

#[test]
fn a_row_is_one_line_within_the_limit() {
    let at = Position::new(GENERATION);
    assert_eq!(
        at.append(b"no line feed").unwrap_err(),
        RowError::NoLineFeed
    );
    assert_eq!(at.append(b"").unwrap_err(), RowError::NoLineFeed);
    assert_eq!(at.append(b"a\nb\n").unwrap_err(), RowError::SeveralLines);
    let mut long = vec![b'x'; MAX_ROW_BYTES - 1];
    long.push(b'\n');
    assert!(at.append(&long).is_ok());
    long.insert(0, b'x');
    assert_eq!(at.append(&long).unwrap_err(), RowError::TooLong);
    assert_eq!(
        link(&GENERATION, 0, &start(&GENERATION), b"x\n").unwrap_err(),
        RowError::NoNumber
    );
    // A carriage return is a byte of the row like any other.
    assert!(at.append(b"x\r\n").is_ok());
}

#[test]
fn a_changed_row_is_found_at_its_number_and_what_precedes_it_is_kept() {
    let (mut data, companion) = three();
    let second = data.iter().position(|b| *b == b'2').unwrap();
    data[second] = b'9';
    let report = verify(&data, Some(&companion));
    assert_eq!(report.finding, Finding::Altered { seq: 2 });
    assert_eq!((report.verified, report.end), (1, 8));
    assert_eq!(
        report.head,
        Companion::parse(&companion).ok().map(|c| c.entries[0].link)
    );
}

#[test]
fn rows_exchanged_or_cut_differently_are_altered() {
    let (data, companion) = three();
    // The second and third rows, exchanged. Every byte is still there.
    let mut exchanged = data[..8].to_vec();
    exchanged.extend_from_slice(&data[16..]);
    exchanged.extend_from_slice(&data[8..16]);
    assert_eq!(finding(&exchanged, &companion), Finding::Altered { seq: 2 });

    // The same bytes with the boundary of two rows moved by one byte.
    let (data, _) = pair(&[b"ab\n", b"c\n"]);
    let (_, moved) = pair(&[b"a\n", b"bc\n"]);
    assert_eq!(data.len(), 5);
    assert_eq!(finding(b"ab\nc\n", &moved), Finding::Altered { seq: 1 });
}

#[test]
fn a_row_number_or_a_generation_that_was_changed_breaks_the_link() {
    let (data, companion) = three();
    // The same rows under another generation.
    let mut other = header(&Generation([8; 16]));
    other.extend_from_slice(&companion[HEADER_BYTES..]);
    assert_eq!(finding(&data, &other), Finding::Altered { seq: 1 });

    // An entry that keeps its link and claims another offset.
    let parsed = Companion::parse(&companion).unwrap();
    let mut shifted = header(&GENERATION);
    for (index, entry) in parsed.entries.iter().enumerate() {
        let entry = Entry {
            end: if index == 0 { entry.end - 1 } else { entry.end },
            ..*entry
        };
        shifted.extend(entry.encode());
    }
    assert_eq!(finding(&data, &shifted), Finding::Altered { seq: 1 });
}

#[test]
fn a_record_file_cut_short_is_the_companion_running_ahead() {
    let (data, companion) = three();
    assert_eq!(
        finding(&data[..16], &companion),
        Finding::CompanionAhead { seq: 3 }
    );
    // Cut inside a row: that row is the first one missing.
    assert_eq!(
        finding(&data[..12], &companion),
        Finding::CompanionAhead { seq: 2 }
    );
    assert_eq!(finding(&[], &companion), Finding::CompanionAhead { seq: 1 });
    let report = verify(&data[..16], Some(&companion));
    assert_eq!((report.verified, report.end), (2, 16));
}

#[test]
fn rows_past_the_last_entry_are_outside_the_chain() {
    let (mut data, companion) = three();
    data.extend_from_slice(b"{\"n\":4}\n");
    assert_eq!(
        finding(&data, &companion),
        Finding::DataAhead {
            bytes: 8,
            partial: false
        }
    );
    data.extend_from_slice(b"{\"n\":5");
    let report = verify(&data, Some(&companion));
    assert_eq!(
        report.finding,
        Finding::DataAhead {
            bytes: 14,
            partial: true
        }
    );
    // What was chained stays verified, and is told apart from the surplus.
    assert_eq!((report.verified, report.end), (3, 24));
}

#[test]
fn without_a_companion_file_nothing_is_checked() {
    let (data, _) = three();
    let report = verify(&data, None);
    assert_eq!(report.finding, Finding::Unchained);
    assert_eq!(
        (report.generation, report.head, report.verified),
        (None, None, 0)
    );
    assert_eq!(verify(&[], None).finding, Finding::Unchained);
}

#[test]
fn a_companion_file_is_parsed_strictly_and_never_in_part() {
    let (data, companion) = three();
    let malformed = |bytes: &[u8]| match finding(&data, bytes) {
        Finding::Malformed(why) => why,
        other => panic!("accepted as {other:?}"),
    };
    assert_eq!(malformed(b""), Malformed::Header);
    assert_eq!(malformed(&companion[..HEADER_BYTES - 1]), Malformed::Header);
    let mut wrong = companion.clone();
    wrong[21] = b'2';
    assert_eq!(malformed(&wrong), Malformed::Header);
    let mut upper = companion.clone();
    upper[40] = b'A';
    assert_eq!(malformed(&upper), Malformed::Header);

    assert_eq!(
        malformed(&companion[..companion.len() - 1]),
        Malformed::PartialEntry
    );
    let mut extra = companion.clone();
    extra.push(b'\n');
    assert_eq!(malformed(&extra), Malformed::PartialEntry);

    let entry = |n: usize| HEADER_BYTES + n * ENTRY_BYTES;
    for (at, byte) in [
        (0, b' '),
        (0, b'+'),
        (20, b'\t'),
        (42, b'G'),
        (42, b'A'),
        (106, b' '),
    ] {
        let mut bad = companion.clone();
        bad[entry(1) + at] = byte;
        assert_eq!(malformed(&bad), Malformed::Entry { seq: 2 }, "byte {at}");
    }
    // Entries out of order, repeated or missing.
    let (first, second, third) = (
        &companion[entry(0)..entry(1)],
        &companion[entry(1)..entry(2)],
        &companion[entry(2)..],
    );
    let build = |parts: &[&[u8]]| [&companion[..HEADER_BYTES], &parts.concat()[..]].concat();
    assert_eq!(
        malformed(&build(&[second, first, third])),
        Malformed::Order { seq: 1 }
    );
    assert_eq!(
        malformed(&build(&[first, first, third])),
        Malformed::Order { seq: 2 }
    );
    assert_eq!(
        malformed(&build(&[first, third])),
        Malformed::Order { seq: 2 }
    );
    // An entry that does not end after the one before it.
    let mut parsed = Companion::parse(&companion).unwrap();
    parsed.entries[1].end = parsed.entries[0].end;
    let flat: Vec<u8> = parsed.entries.iter().flat_map(Entry::encode).collect();
    assert_eq!(malformed(&build(&[&flat])), Malformed::Offset { seq: 2 });
    // The header is still read where it can be, to name the pair.
    assert_eq!(verify(&data, Some(&extra)).generation, Some(GENERATION));
}

/// Two writers share a pair. Each follows what the other appended before it
/// appends, under a lock the caller holds.
#[test]
fn a_writer_follows_another_writer_and_continues_the_same_chain() {
    let (mut data, mut companion) = pair(&[]);
    let (mut a, mut b) = (Position::new(GENERATION), Position::new(GENERATION));
    let write = |at: &mut Position, row: &[u8], data: &mut Vec<u8>, companion: &mut Vec<u8>| {
        // Under the lock: catch up, then append.
        let rows = &data[at.end as usize..];
        let entries = &companion[HEADER_BYTES + at.seq as usize * ENTRY_BYTES..];
        *at = at.follow(rows, entries).unwrap();
        let (entry, next) = at.append(row).unwrap();
        data.extend_from_slice(row);
        companion.extend(entry.encode());
        *at = next;
    };
    write(&mut a, b"a1\n", &mut data, &mut companion);
    write(&mut b, b"b1\n", &mut data, &mut companion);
    write(&mut b, b"b2\n", &mut data, &mut companion);
    write(&mut a, b"a2\n", &mut data, &mut companion);
    assert_eq!((a.seq, b.seq), (4, 3));
    let report = verify(&data, Some(&companion));
    assert_eq!((report.finding, report.verified), (Finding::Intact, 4));
    assert_eq!(report.head, Some(a.head));
    assert_eq!(data, b"a1\nb1\nb2\na2\n");
}

#[test]
fn a_writer_does_not_continue_a_pair_that_stopped_matching() {
    let (data, companion) = three();
    let at = Position::new(GENERATION);
    let entries = &companion[HEADER_BYTES..];
    assert_eq!(at.follow(&data, entries).unwrap().seq, 3);

    // A row changed by someone else.
    let mut changed = data.clone();
    changed[9] ^= 1;
    assert_eq!(
        at.follow(&changed, entries),
        Err(Finding::Altered { seq: 2 })
    );
    // Rows with no entry: another writer stopped between the two files.
    let mut ahead = data.clone();
    ahead.extend_from_slice(b"x\n");
    assert_eq!(
        at.follow(&ahead, entries),
        Err(Finding::DataAhead {
            bytes: 2,
            partial: false
        })
    );
    // Entries with no rows.
    assert_eq!(
        at.follow(&data[..16], entries),
        Err(Finding::CompanionAhead { seq: 3 })
    );
    // A torn entry.
    assert_eq!(
        at.follow(&data, &entries[..entries.len() - 3]),
        Err(Finding::Malformed(Malformed::PartialEntry))
    );
    // Entries that do not continue this position.
    assert_eq!(
        at.follow(&data[8..], &entries[ENTRY_BYTES..]),
        Err(Finding::Malformed(Malformed::Order { seq: 1 }))
    );
}
