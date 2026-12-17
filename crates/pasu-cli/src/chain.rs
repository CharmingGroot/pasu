//! A run record file that is written together with its companion file.
//!
//! `pasu-integrity` defines the chain. This module does what that package
//! leaves to its caller: it opens the two files, takes the lock that keeps
//! several runs apart, makes the generation of a new pair and writes the two
//! files in the order that makes a crash recognizable.
//!
//! Several runs may write to one file. A lock is held for one row at a time:
//! under it the writer first follows what others appended since its own last
//! row, then appends. The record file is written and synced before the
//! companion, so a crash in between leaves a row without an entry, which a
//! reader reports as data running ahead and never mistakes for an altered
//! row.
//!
//! Nothing is repaired. A pair that does not match is refused before the
//! command starts, and a pair that stops matching while a run writes to it
//! is not written to again.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use pasu_integrity::{
    Finding, GENERATION_BYTES, Generation, HEADER_BYTES, Position, header, parse_header, verify,
};

const RANDOM: &str = "/dev/urandom";
const MODE: u32 = 0o600;

/// The companion file of `events`: the same name with `.chain` appended.
pub fn companion_path(events: &Path) -> PathBuf {
    let mut name = events.as_os_str().to_owned();
    name.push(".chain");
    PathBuf::from(name)
}

/// Holds the exclusive lock on a file until dropped.
struct Locked<'a>(&'a File);

impl<'a> Locked<'a> {
    fn acquire(file: &'a File) -> anyhow::Result<Self> {
        loop {
            // SAFETY: the descriptor belongs to `file`, which outlives the call.
            #[allow(unsafe_code)]
            let failed = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0;
            if !failed {
                return Ok(Self(file));
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(error).context("lock the run record file");
            }
        }
    }
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        // SAFETY: as above. Closing the file releases the lock as well.
        #[allow(unsafe_code)]
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn describe(finding: Finding) -> String {
    match finding {
        Finding::Intact => "intact".into(),
        Finding::Unchained => "it has no companion file".into(),
        Finding::Malformed(_) => "its companion file is not one this version reads".into(),
        Finding::Altered { seq } => format!("row {seq} is not the row its link was made for"),
        Finding::DataAhead { bytes, partial } => format!(
            "{bytes} byte(s) follow the last chained row{}",
            if partial {
                ", ending in a row that was not finished"
            } else {
                ""
            }
        ),
        Finding::CompanionAhead { seq } => {
            format!("the companion file describes rows from {seq} on that the file does not hold")
        }
    }
}

/// What to do about a pair that cannot be continued.
const ROTATE: &str = "Nothing was changed. Keep both files as they are and pass a new path to \
                      --events; `pasu-analyze verify --events` says how far the old rows verify.";

fn read_from(file: &File, from: u64, what: &str) -> anyhow::Result<Vec<u8>> {
    let len = file
        .metadata()
        .with_context(|| format!("stat {what}"))?
        .len();
    let mut bytes = vec![0; usize::try_from(len.saturating_sub(from)).context("file size")?];
    file.read_exact_at(&mut bytes, from)
        .with_context(|| format!("read {what}"))?;
    Ok(bytes)
}

/// A record file and its companion, open for appending.
pub struct ChainedFile {
    data: File,
    companion: File,
    at: Position,
    /// Why the pair is no longer written to, once it is not.
    stopped: Option<String>,
}

impl ChainedFile {
    /// Open the pair at `path` for appending, creating it when neither file
    /// holds anything yet.
    ///
    /// # Errors
    /// When the files cannot be opened or locked, when a record file with
    /// rows has no companion, when a companion exists without a record file,
    /// or when the pair does not verify. Nothing is created or changed in
    /// any of those cases, and the caller must not start its command.
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let companion_path = companion_path(path);
        let existed = path.exists();
        let data = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .mode(MODE)
            .open(path)
            .with_context(|| format!("open events file {}", path.display()))?;
        let refuse = |why: String| {
            if !existed {
                // The file was made a moment ago and holds nothing.
                let _ = std::fs::remove_file(path);
            }
            anyhow::anyhow!("events file {}: {why}. {ROTATE}", path.display())
        };
        let lock = Locked::acquire(&data)?;
        let rows = read_from(&data, 0, "the events file")?;
        let existing = match std::fs::read(&companion_path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error).with_context(|| format!("read {}", companion_path.display()));
            }
        };
        let at = match existing {
            None if rows.is_empty() => {
                let generation = new_generation()?;
                let mut created = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(MODE)
                    .open(&companion_path)
                    .with_context(|| format!("create {}", companion_path.display()))?;
                created
                    .write_all(&header(&generation))
                    .and_then(|()| created.sync_all())
                    .with_context(|| format!("write {}", companion_path.display()))?;
                Position::new(generation)
            }
            None => {
                return Err(refuse(
                    "it holds records and has no companion file, so they cannot be chained".into(),
                ));
            }
            Some(bytes) => {
                let report = verify(&rows, Some(&bytes));
                if report.finding != Finding::Intact {
                    return Err(refuse(describe(report.finding)));
                }
                let (Some(generation), Some(head)) = (report.generation, report.head) else {
                    return Err(refuse("its companion file names no generation".into()));
                };
                Position {
                    generation,
                    seq: report.verified,
                    end: report.end,
                    head,
                }
            }
        };
        let companion = OpenOptions::new()
            .read(true)
            .append(true)
            .open(&companion_path)
            .with_context(|| format!("open {}", companion_path.display()))?;
        drop(lock);
        Ok(Self {
            data,
            companion,
            at,
            stopped: None,
        })
    }

    /// Whether an earlier append found the pair damaged or failed half way.
    pub fn stopped(&self) -> bool {
        self.stopped.is_some()
    }

    /// Append one row, which must end with a line feed.
    ///
    /// # Errors
    /// When the pair no longer continues this writer's position, or a write
    /// fails. The pair is then not written to again by this writer: every
    /// later call fails without touching either file.
    pub fn append(&mut self, row: &[u8]) -> anyhow::Result<()> {
        if let Some(why) = &self.stopped {
            anyhow::bail!("the run record file is no longer written to: {why}");
        }
        let result = self.append_locked(row);
        if let Err(error) = &result {
            self.stopped = Some(format!("{error:#}"));
        }
        result
    }

    fn append_locked(&mut self, row: &[u8]) -> anyhow::Result<()> {
        let _lock = Locked::acquire(&self.data)?;
        // What other runs appended since this writer's last row.
        let rows = read_from(&self.data, self.at.end, "the events file")?;
        let entries_from = HEADER_BYTES as u64 + self.at.seq * pasu_integrity::ENTRY_BYTES as u64;
        let entries = read_from(&self.companion, entries_from, "the companion file")?;
        let generation = parse_header(&read_header(&self.companion)?)
            .map_err(|_| anyhow::anyhow!("the companion file no longer starts with its header"))?;
        anyhow::ensure!(
            generation == self.at.generation,
            "the companion file was replaced by one of another generation"
        );
        let at = self.at.follow(&rows, &entries).map_err(|finding| {
            anyhow::anyhow!("the pair stopped matching: {}", describe(finding))
        })?;
        let (entry, next) = at
            .append(row)
            .map_err(|error| anyhow::anyhow!("run record: {error}"))?;
        // The row first and durably, then its entry: a crash between the two
        // leaves a row without an entry and never an entry without a row.
        (&self.data)
            .write_all(row)
            .and_then(|()| self.data.sync_data())
            .context("write run record")?;
        (&self.companion)
            .write_all(&entry.encode())
            .and_then(|()| self.companion.sync_data())
            .context("write the companion entry")?;
        self.at = next;
        Ok(())
    }
}

fn read_header(companion: &File) -> anyhow::Result<Vec<u8>> {
    let mut bytes = vec![0; HEADER_BYTES];
    companion
        .read_exact_at(&mut bytes, 0)
        .context("read the companion header")?;
    Ok(bytes)
}

/// The identifier of a new pair, from the operating system's random source.
fn new_generation() -> anyhow::Result<Generation> {
    let mut bytes = [0u8; GENERATION_BYTES];
    File::open(RANDOM)
        .and_then(|mut random| random.read_exact(&mut bytes))
        .with_context(|| format!("read {RANDOM}"))?;
    Ok(Generation(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pasu_integrity::{Companion, ENTRY_BYTES};

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let mut id = [0u8; 8];
            File::open(RANDOM).unwrap().read_exact(&mut id).unwrap();
            let suffix: String = id.iter().map(|b| format!("{b:02x}")).collect();
            let path = std::env::temp_dir().join(format!("pasu-chain-{name}-{suffix}"));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn events(&self) -> PathBuf {
            self.0.join("events.jsonl")
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn row(text: &str) -> Vec<u8> {
        format!("{{\"n\":\"{text}\"}}\n").into_bytes()
    }

    fn checked(events: &Path) -> pasu_integrity::Report {
        let data = std::fs::read(events).unwrap();
        let companion = std::fs::read(companion_path(events)).ok();
        verify(&data, companion.as_deref())
    }

    fn both(events: &Path) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        (
            std::fs::read(events).ok(),
            std::fs::read(companion_path(events)).ok(),
        )
    }

    #[test]
    fn a_new_pair_is_created_and_every_row_is_chained() {
        let dir = Dir::new("new");
        let events = dir.events();
        let mut file = ChainedFile::open(&events).unwrap();
        assert_eq!(checked(&events).finding, Finding::Intact);
        assert_eq!(checked(&events).verified, 0);
        for n in 1..=3 {
            file.append(&row(&n.to_string())).unwrap();
            let report = checked(&events);
            assert_eq!((report.finding, report.verified), (Finding::Intact, n));
        }
        let data = std::fs::read(&events).unwrap();
        assert_eq!(data, [row("1"), row("2"), row("3")].concat());
        // Both files are private to the user that runs the guard.
        use std::os::unix::fs::PermissionsExt as _;
        for path in [events.clone(), companion_path(&events)] {
            let mode = std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, MODE);
        }
    }

    #[test]
    fn an_empty_record_file_alone_starts_a_pair() {
        let dir = Dir::new("empty");
        let events = dir.events();
        std::fs::write(&events, b"").unwrap();
        ChainedFile::open(&events)
            .unwrap()
            .append(&row("1"))
            .unwrap();
        assert_eq!(checked(&events).verified, 1);
    }

    #[test]
    fn two_pairs_never_share_a_generation() {
        let (a, b) = (Dir::new("gen-a"), Dir::new("gen-b"));
        ChainedFile::open(&a.events()).unwrap();
        ChainedFile::open(&b.events()).unwrap();
        assert_ne!(
            checked(&a.events()).generation,
            checked(&b.events()).generation
        );
    }

    #[test]
    fn a_later_run_continues_the_same_chain() {
        let dir = Dir::new("restart");
        let events = dir.events();
        {
            let mut first = ChainedFile::open(&events).unwrap();
            first.append(&row("a1")).unwrap();
            first.append(&row("a2")).unwrap();
        }
        let generation = checked(&events).generation;
        let mut second = ChainedFile::open(&events).unwrap();
        second.append(&row("b1")).unwrap();
        let report = checked(&events);
        assert_eq!((report.finding, report.verified), (Finding::Intact, 3));
        assert_eq!(report.generation, generation);
    }

    /// Two runs hold the file at once and take turns.
    #[test]
    fn two_writers_at_once_share_one_chain() {
        let dir = Dir::new("two");
        let events = dir.events();
        let mut a = ChainedFile::open(&events).unwrap();
        let mut b = ChainedFile::open(&events).unwrap();
        a.append(&row("a1")).unwrap();
        b.append(&row("b1")).unwrap();
        b.append(&row("b2")).unwrap();
        a.append(&row("a2")).unwrap();
        let report = checked(&events);
        assert_eq!((report.finding, report.verified), (Finding::Intact, 4));
        assert_eq!(
            std::fs::read(&events).unwrap(),
            [row("a1"), row("b1"), row("b2"), row("a2")].concat()
        );
    }

    /// The same from several threads, each with its own open pair, as
    /// separate runs have. No row is lost, torn or chained twice.
    #[test]
    fn concurrent_writers_lose_and_tear_nothing() {
        const WRITERS: usize = 4;
        const ROWS: usize = 50;
        let dir = Dir::new("threads");
        let events = dir.events();
        ChainedFile::open(&events).unwrap();
        let handles: Vec<_> = (0..WRITERS)
            .map(|w| {
                let events = events.clone();
                std::thread::spawn(move || {
                    let mut file = ChainedFile::open(&events).unwrap();
                    for n in 0..ROWS {
                        file.append(&row(&format!("w{w}-{n}"))).unwrap();
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        let report = checked(&events);
        assert_eq!(report.finding, Finding::Intact);
        assert_eq!(report.verified, (WRITERS * ROWS) as u64);
        let text = String::from_utf8(std::fs::read(&events).unwrap()).unwrap();
        for w in 0..WRITERS {
            // Each writer's rows are all there, in the order it wrote them.
            let own: Vec<&str> = text
                .lines()
                .filter(|line| line.contains(&format!("\"w{w}-")))
                .collect();
            let expected: Vec<String> = (0..ROWS)
                .map(|n| format!("{{\"n\":\"w{w}-{n}\"}}"))
                .collect();
            assert_eq!(own, expected);
        }
    }

    #[test]
    fn records_without_a_companion_are_not_appended_to() {
        let dir = Dir::new("bare");
        let events = dir.events();
        std::fs::write(&events, row("old")).unwrap();
        let before = both(&events);
        let error = ChainedFile::open(&events).err().unwrap().to_string();
        assert!(error.contains("no companion file"), "{error}");
        assert!(error.contains("pass a new path to --events"), "{error}");
        // Neither file was changed, and no companion was left behind.
        assert_eq!(both(&events), before);
        assert_eq!(before.1, None);
    }

    #[test]
    fn a_companion_without_its_record_file_is_not_adopted() {
        let dir = Dir::new("orphan");
        let events = dir.events();
        {
            ChainedFile::open(&events)
                .unwrap()
                .append(&row("1"))
                .unwrap();
        }
        std::fs::remove_file(&events).unwrap();
        let companion = std::fs::read(companion_path(&events)).unwrap();
        let error = ChainedFile::open(&events).err().unwrap().to_string();
        assert!(error.contains("does not hold"), "{error}");
        // The record file made for the attempt is gone again.
        assert!(!events.exists());
        assert_eq!(std::fs::read(companion_path(&events)).unwrap(), companion);
    }

    /// A writer that stopped between the two files, a torn row, a changed
    /// row, a cut companion: each is refused as it is.
    #[test]
    fn a_pair_that_does_not_verify_is_refused_unchanged() {
        let build = |name: &str| {
            let dir = Dir::new(name);
            let mut file = ChainedFile::open(&dir.events()).unwrap();
            for n in 1..=3 {
                file.append(&row(&n.to_string())).unwrap();
            }
            dir
        };
        let append = |path: &Path, bytes: &[u8]| {
            OpenOptions::new()
                .append(true)
                .open(path)
                .unwrap()
                .write_all(bytes)
                .unwrap();
        };
        type Damage = Box<dyn Fn(&Path)>;
        let cases: Vec<(&str, Damage, &str)> = vec![
            (
                "ahead",
                Box::new(move |e| append(e, &row("4"))),
                "follow the last chained row",
            ),
            (
                "torn",
                Box::new(move |e| append(e, b"{\"n\":")),
                "was not finished",
            ),
            (
                "changed",
                Box::new(|e| {
                    let mut data = std::fs::read(e).unwrap();
                    data[6] = b'9';
                    std::fs::write(e, data).unwrap();
                }),
                "row 1 is not the row",
            ),
            (
                "cut",
                Box::new(|e| {
                    let data = std::fs::read(e).unwrap();
                    std::fs::write(e, &data[..data.len() - 4]).unwrap();
                }),
                "does not hold",
            ),
            (
                "partial-entry",
                Box::new(|e| {
                    let path = companion_path(e);
                    let bytes = std::fs::read(&path).unwrap();
                    std::fs::write(path, &bytes[..bytes.len() - 5]).unwrap();
                }),
                "not one this version reads",
            ),
            (
                "entries-gone",
                Box::new(|e| {
                    let path = companion_path(e);
                    let bytes = std::fs::read(&path).unwrap();
                    std::fs::write(path, &bytes[..bytes.len() - ENTRY_BYTES]).unwrap();
                }),
                "follow the last chained row",
            ),
        ];
        for (name, damage, expected) in cases {
            let dir = build(name);
            let events = dir.events();
            damage(&events);
            let before = both(&events);
            let error = ChainedFile::open(&events).err().unwrap().to_string();
            assert!(error.contains(expected), "{name}: {error}");
            assert_eq!(both(&events), before, "{name}: a refused pair was changed");
        }
    }

    /// The pair is damaged by someone else while a run is writing to it.
    #[test]
    fn a_writer_stops_when_the_pair_stops_matching() {
        let dir = Dir::new("midrun");
        let events = dir.events();
        let mut file = ChainedFile::open(&events).unwrap();
        file.append(&row("1")).unwrap();
        assert!(!file.stopped());
        // Another program appends a row and no entry.
        OpenOptions::new()
            .append(true)
            .open(&events)
            .unwrap()
            .write_all(&row("foreign"))
            .unwrap();
        let before = both(&events);
        let error = file.append(&row("2")).err().unwrap().to_string();
        assert!(error.contains("stopped matching"), "{error}");
        assert!(file.stopped());
        // It does not write again, also when asked to.
        let error = file.append(&row("3")).err().unwrap().to_string();
        assert!(error.contains("no longer written to"), "{error}");
        assert_eq!(both(&events), before);
        // What was chained before the damage still verifies.
        assert_eq!(checked(&events).verified, 1);
    }

    #[test]
    fn a_replaced_companion_stops_the_writer() {
        let dir = Dir::new("replaced");
        let other = Dir::new("replaced-other");
        let events = dir.events();
        let mut file = ChainedFile::open(&events).unwrap();
        file.append(&row("1")).unwrap();
        // The same row chained under another generation, copied over.
        ChainedFile::open(&other.events())
            .unwrap()
            .append(&row("1"))
            .unwrap();
        let foreign = std::fs::read(companion_path(&other.events())).unwrap();
        let mut companion = OpenOptions::new()
            .write(true)
            .open(companion_path(&events))
            .unwrap();
        companion.write_all(&foreign).unwrap();
        drop(companion);
        let error = file.append(&row("2")).err().unwrap().to_string();
        assert!(error.contains("another generation"), "{error}");
        assert_eq!(std::fs::read(&events).unwrap(), row("1"));
    }

    #[test]
    fn a_row_that_is_not_one_line_is_not_written() {
        let dir = Dir::new("row");
        let events = dir.events();
        let mut file = ChainedFile::open(&events).unwrap();
        assert!(file.append(b"no line feed").is_err());
        assert_eq!(std::fs::read(&events).unwrap(), b"");
        assert_eq!(
            Companion::parse(&std::fs::read(companion_path(&events)).unwrap())
                .unwrap()
                .entries
                .len(),
            0
        );
    }
}
