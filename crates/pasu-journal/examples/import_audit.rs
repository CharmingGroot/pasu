//! Offline JSONL import. Never print record values or input paths.
use pasu_journal::{Error, Journal};
use std::{env, fs::File, io::BufReader, process::ExitCode};

fn run() -> Result<(), Error> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [db, file, batch, limit] = args.as_slice() else {
        eprintln!("usage: import_audit DATABASE JSONL BATCH ROW_LIMIT");
        return Err(Error::InvalidBatch);
    };
    let batch = batch.to_str().ok_or(Error::InvalidBatch)?;
    let limit = limit
        .to_str()
        .and_then(|s| s.parse().ok())
        .ok_or(Error::InvalidLimit)?;
    let input = File::open(file).map_err(Error::Read)?;
    if !input.metadata().map_err(Error::Read)?.is_file() {
        return Err(Error::InvalidBatch);
    }
    let mut journal = Journal::open_for_import(db, limit)?;
    let result = journal.import_audit(batch, BufReader::new(input))?;
    println!("stored={} duplicates={}", result.stored, result.duplicates);
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            match err {
                Error::InvalidLine(n) => eprintln!("invalid audit record at line {n}"),
                Error::InvalidBatch => eprintln!("invalid input or batch identifier"),
                Error::Conflict => eprintln!("batch conflicts with previous import"),
                Error::InvalidLimit => eprintln!("row or byte limit exceeded"),
                Error::Read(_) => eprintln!("input read failed"),
                _ => eprintln!("journal unavailable or incompatible"),
            }
            ExitCode::FAILURE
        }
    }
}
