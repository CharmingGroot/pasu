//! The implementation against vectors computed apart from it.

use pasu_integrity::{
    header, link, start, verify, Companion, Entry, Finding, Generation, Link, ENTRY_BYTES,
    HEADER_BYTES, MAX_ROW_BYTES,
};
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../SPEC/vectors/run-jsonl-chain.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn the_constants_are_the_ones_the_specification_states() {
    assert_eq!((HEADER_BYTES, ENTRY_BYTES, MAX_ROW_BYTES), (68, 107, 65537));
    assert_eq!(pasu_integrity::DOMAIN, vectors()["domain"]);
}

#[test]
fn links_entries_and_the_header_match_the_vectors() {
    let v = vectors();
    let generation = Generation::parse(v["generation"].as_str().unwrap()).unwrap();
    assert_eq!(start(&generation).to_string(), v["start_link"]);
    assert_eq!(header(&generation), bytes(&v["header_hex"]));
    let mut head = start(&generation);
    for row in v["rows"].as_array().unwrap() {
        let seq = row["seq"].as_u64().unwrap();
        head = link(&generation, seq, &head, &bytes(&row["row_hex"])).unwrap();
        assert_eq!(head.to_string(), row["link"]);
        let entry = Entry {
            seq,
            end: row["end"].as_u64().unwrap(),
            link: head,
        };
        assert_eq!(entry.encode(), row["entry"].as_str().unwrap().as_bytes());
        assert_eq!(Entry::parse(&entry.encode()), Some(entry));
    }
    assert_eq!(head.to_string(), v["head"]);
}

#[test]
fn the_vector_pair_verifies_and_reports_its_head() {
    let v = vectors();
    let (data, companion) = (bytes(&v["data_hex"]), bytes(&v["companion_hex"]));
    let report = verify(&data, Some(&companion));
    assert_eq!(report.finding, Finding::Intact);
    assert_eq!(report.verified, 4);
    assert_eq!(report.end, data.len() as u64);
    assert_eq!(report.head.unwrap().to_string(), v["head"]);
    assert_eq!(report.generation.unwrap().to_string(), v["generation"]);
    assert_eq!(Companion::parse(&companion).unwrap().entries.len(), 4);

    let empty = &v["empty"];
    let report = verify(&[], Some(&bytes(&empty["companion_hex"])));
    assert_eq!((report.finding, report.verified), (Finding::Intact, 0));
    assert_eq!(report.head.unwrap().to_string(), empty["head"]);
}

#[test]
fn another_generation_never_shares_a_link() {
    let v = vectors();
    let other = &v["other_generation"];
    let generation = Generation::parse(other["generation"].as_str().unwrap()).unwrap();
    assert_eq!(start(&generation).to_string(), other["start_link"]);
    let first = bytes(&v["rows"][0]["row_hex"]);
    let found = link(&generation, 1, &start(&generation), &first).unwrap();
    assert_eq!(found.to_string(), other["first_link"]);
    assert!(Link::parse(v["rows"][0]["link"].as_str().unwrap()).unwrap() != found);
}
