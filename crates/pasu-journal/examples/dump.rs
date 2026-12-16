//! Print the records after the cursor without acknowledging them.
//! `cargo run -p pasu-journal --example dump -- journal.db`
use pasu_journal::{Journal, Record};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("usage: dump <journal.db>")?;
    // The limit only matters to a writer. Never trim someone else's journal.
    let mut journal = Journal::open_for_import(path, u32::MAX)?;
    let page = journal.replay(256)?;
    if page.missing != 0 {
        println!("{} record(s) were evicted before this page", page.missing);
    }
    for (sequence, record) in page.records {
        match record {
            Record::Observation(event) => println!("{sequence} {}", serde_json::to_string(&event)?),
            Record::Legacy(row) => println!("{sequence} legacy {}", serde_json::to_string(&row)?),
        }
    }
    Ok(())
}
