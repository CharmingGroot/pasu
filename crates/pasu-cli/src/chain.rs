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

/// The bytes of `file` from `from` to its end.
///
/// A file that ends before `from` lost bytes this writer had confirmed. That
/// is an error here and never an empty read: nothing new and something
/// missing are not the same.
fn read_from(file: &File, from: u64, what: &str) -> anyhow::Result<Vec<u8>> {
    let len = file
        .metadata()
        .with_context(|| format!("stat {what}"))?
        .len();
    anyhow::ensure!(
        len >= from,
        "{what} is shorter than when this run last wrote to it: {len} byte(s), {from} confirmed"
    );
    let mut bytes = vec![0; usize::try_from(len - from).context("file size")?];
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
    /// or when the pair does not verify. Neither file is changed in any of
    /// those cases and no file is removed, whoever made it. The caller must
    /// not start its command.
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        Self::open_between(path, &mut || {})
    }

    /// [`ChainedFile::open`] with a point right after the record file was
    /// found missing, for tests that let another run create the pair there.
    fn open_between(path: &Path, missing: &mut dyn FnMut()) -> anyhow::Result<Self> {
        let companion_path = companion_path(path);
        let refuse =
            |why: String| anyhow::anyhow!("events file {}: {why}. {ROTATE}", path.display());
        let open = |create: bool| {
            let mut options = OpenOptions::new();
            options.read(true).append(true).mode(MODE);
            if create {
                // Fails when the file is there by now: then it is another
                // run's, and it is opened as one that exists.
                options.create_new(true);
            }
            options.open(path)
        };
        let context = || format!("open events file {}", path.display());
        let data = match open(false) {
            Ok(data) => data,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing();
                // A companion with no record file is what is left of a pair
                // whose rows are gone. It is refused before anything is
                // made: a header alone would verify against an empty file.
                //
                // But the record file was looked for a moment ago, and
                // another run may have made the whole pair since. So it is
                // looked for once more, still without creating it. Found, it
                // is that run's pair and is verified under the lock like any
                // other. Still missing, the companion stands alone.
                let alone = companion_path
                    .try_exists()
                    .with_context(|| format!("look for {}", companion_path.display()))?;
                if alone {
                    return match open(false) {
                        Ok(data) => Self::attach(path, data),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(refuse(
                            "its companion file exists and it has no record file".into(),
                        )),
                        // Not absent: unreadable. That is its own error.
                        Err(error) => Err(error).with_context(context),
                    };
                }
                match open(true) {
                    Ok(data) => data,
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        open(false).with_context(context)?
                    }
                    Err(error) => return Err(error).with_context(context),
                }
            }
            Err(error) => return Err(error).with_context(context),
        };
        Self::attach(path, data)
    }

    /// Verify or create the pair of the open record file `data`, under its
    /// lock, and take the writer's position.
    fn attach(path: &Path, data: File) -> anyhow::Result<Self> {
        let companion_path = companion_path(path);
        let refuse =
            |why: String| anyhow::anyhow!("events file {}: {why}. {ROTATE}", path.display());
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
            // Neither file holds anything. Under the lock, so of the runs
            // that start together one makes the companion and the others
            // find it.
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
        self.append_between(row, &mut || {})
    }

    /// [`ChainedFile::append`] with a point after the pair was checked and
    /// before the row is written, for tests that change a file there.
    fn append_between(&mut self, row: &[u8], checked: &mut dyn FnMut()) -> anyhow::Result<()> {
        self.append_at(row, checked, &mut || {})
    }

    /// The same with a second point, after the row was written and checked
    /// and before its entry is written.
    fn append_at(
        &mut self,
        row: &[u8],
        checked: &mut dyn FnMut(),
        written: &mut dyn FnMut(),
    ) -> anyhow::Result<()> {
        if let Some(why) = &self.stopped {
            anyhow::bail!("the run record file is no longer written to: {why}");
        }
        let result = self.append_locked(row, checked, written);
        if let Err(error) = &result {
            self.stopped = Some(format!("{error:#}"));
        }
        result
    }

    fn append_locked(
        &mut self,
        row: &[u8],
        checked: &mut dyn FnMut(),
        written: &mut dyn FnMut(),
    ) -> anyhow::Result<()> {
        let _lock = Locked::acquire(&self.data)?;
        // What other runs appended since this writer's last row.
        // Checked before anything is appended: a file that lost bytes this
        // run confirmed is not the one it was writing.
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
        checked();
        // The lock keeps out the runs that take it. It does not keep out a
        // program that changes a file without it, and such a change can fall
        // between the check above and a write below. So each write is
        // followed by a look at where the file now ends. An entry is written
        // only for a row that is where the chain says it is.
        let entries_end = HEADER_BYTES as u64 + at.seq * pasu_integrity::ENTRY_BYTES as u64;
        // The row first and durably, then its entry: a crash between the two
        // leaves a row without an entry and never an entry without a row.
        (&self.data)
            .write_all(row)
            .and_then(|()| self.data.sync_data())
            .context("write run record")?;
        ends_at(&self.data, at.end + row.len() as u64, "the events file")?;
        ends_at(&self.companion, entries_end, "the companion file")?;
        let entry = entry.encode();
        written();
        (&self.companion)
            .write_all(&entry)
            .and_then(|()| self.companion.sync_data())
            .context("write the companion entry")?;
        ends_at(
            &self.companion,
            entries_end + entry.len() as u64,
            "the companion file",
        )?;
        // The record file once more, after the entry is durable and before
        // this position is taken: it may have changed while the entry was
        // written, and this may be the last row this run writes.
        ends_at(&self.data, at.end + row.len() as u64, "the events file")?;
        self.at = next;
        Ok(())
    }
}

/// Whether `file` ends where this writer, holding the lock, left it.
fn ends_at(file: &File, expected: u64, what: &str) -> anyhow::Result<()> {
    let len = file
        .metadata()
        .with_context(|| format!("stat {what}"))?
        .len();
    anyhow::ensure!(
        len == expected,
        "{what} changed while this run was writing to it: it ends at byte {len} and not at \
         {expected}. Something that does not take the lock changed it. Keep both files as \
         they are and pass a new path to --events."
    );
    Ok(())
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
        assert!(error.contains("it has no record file"), "{error}");
        // No record file was made for the attempt.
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

    /// Only the header is left of a pair whose record file is gone. With no
    /// row to contradict it, it would verify against a new, empty file.
    #[test]
    fn a_companion_header_without_its_record_file_is_not_adopted() {
        let dir = Dir::new("header-only");
        let events = dir.events();
        ChainedFile::open(&events).unwrap();
        std::fs::remove_file(&events).unwrap();
        let companion = std::fs::read(companion_path(&events)).unwrap();
        assert_eq!(companion.len(), HEADER_BYTES);
        let error = ChainedFile::open(&events).err().unwrap().to_string();
        assert!(error.contains("it has no record file"), "{error}");
        assert!(error.contains("pass a new path to --events"), "{error}");
        // Nothing was made and nothing was touched.
        assert!(!events.exists());
        assert_eq!(std::fs::read(companion_path(&events)).unwrap(), companion);
    }

    /// The same two files with the record file present and empty are a pair
    /// nobody has written to yet.
    #[test]
    fn an_empty_record_file_with_its_header_is_continued() {
        let dir = Dir::new("empty-pair");
        let events = dir.events();
        ChainedFile::open(&events).unwrap();
        let generation = checked(&events).generation;
        let mut file = ChainedFile::open(&events).unwrap();
        file.append(&row("1")).unwrap();
        let report = checked(&events);
        assert_eq!((report.finding, report.verified), (Finding::Intact, 1));
        assert_eq!(report.generation, generation);
    }

    /// Several runs start on a path that does not exist yet. One of them
    /// makes the pair and the others join it.
    #[test]
    fn runs_that_start_together_on_a_new_path_share_one_pair() {
        const RUNS: usize = 8;
        for round in 0..5 {
            let dir = Dir::new(&format!("together-{round}"));
            let events = dir.events();
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(RUNS));
            let handles: Vec<_> = (0..RUNS)
                .map(|n| {
                    let (events, barrier) = (events.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        let mut file = ChainedFile::open(&events).unwrap();
                        file.append(&row(&format!("r{n}"))).unwrap();
                    })
                })
                .collect();
            for handle in handles {
                handle.join().unwrap();
            }
            let report = checked(&events);
            assert_eq!(report.finding, Finding::Intact);
            assert_eq!(report.verified, RUNS as u64);
        }
    }

    /// Run A finds no record file. Before it looks for a companion, run B
    /// creates the pair and writes its first row. A then sees a companion:
    /// not what is left of a lost pair, but the pair B just made.
    #[test]
    fn a_run_that_saw_no_record_file_joins_the_pair_another_run_made_meanwhile() {
        let dir = Dir::new("meanwhile");
        let events = dir.events();
        let mut b = None;
        let mut a = ChainedFile::open_between(&events, &mut || {
            let mut other = ChainedFile::open(&events).unwrap();
            other.append(&row("b")).unwrap();
            b = Some(other);
        })
        .unwrap();
        let mut b = b.expect("the other run started");
        a.append(&row("a")).unwrap();
        let report = checked(&events);
        assert_eq!((report.finding, report.verified), (Finding::Intact, 2));
        // One row of each, once, and no number given twice.
        assert_eq!(
            std::fs::read(&events).unwrap(),
            [row("b"), row("a")].concat()
        );
        let companion = Companion::parse(&std::fs::read(companion_path(&events)).unwrap()).unwrap();
        let numbers: Vec<u64> = companion.entries.iter().map(|e| e.seq).collect();
        assert_eq!(numbers, [1, 2]);
        // Both go on in the one pair.
        b.append(&row("b2")).unwrap();
        a.append(&row("a2")).unwrap();
        let report = checked(&events);
        assert_eq!((report.finding, report.verified), (Finding::Intact, 4));
        assert_eq!(report.generation, Some(companion.generation));
    }

    /// The same moment, and the companion that appears is all there is: the
    /// record file is still missing when it is looked for again.
    #[test]
    fn a_companion_that_appears_without_a_record_file_is_still_refused() {
        let dir = Dir::new("appears");
        let events = dir.events();
        let header = header(&Generation([3; GENERATION_BYTES]));
        let error = ChainedFile::open_between(&events, &mut || {
            std::fs::write(companion_path(&events), &header).unwrap();
        })
        .err()
        .unwrap()
        .to_string();
        assert!(error.contains("it has no record file"), "{error}");
        assert!(!events.exists(), "a record file was made");
        assert_eq!(std::fs::read(companion_path(&events)).unwrap(), header);
    }

    /// A record file that cannot be opened for another reason than being
    /// absent is an error as it is, and is not taken for a missing one.
    #[test]
    fn a_record_file_that_cannot_be_opened_is_not_a_missing_one() {
        let dir = Dir::new("unopenable");
        // A directory where the record file should be.
        let events = dir.events();
        std::fs::create_dir(&events).unwrap();
        let error = format!("{:#}", ChainedFile::open(&events).err().unwrap());
        assert!(error.contains("open events file"), "{error}");
        assert!(!error.contains("no record file"), "{error}");
        assert!(!companion_path(&events).exists());

        // The same when it turns up between the two looks.
        let other = Dir::new("unopenable-later");
        let events = other.events();
        let error = ChainedFile::open_between(&events, &mut || {
            std::fs::create_dir(&events).unwrap();
            std::fs::write(companion_path(&events), b"x").unwrap();
        })
        .err()
        .unwrap();
        let error = format!("{error:#}");
        assert!(error.contains("open events file"), "{error}");
        assert!(!error.contains("no record file"), "{error}");
    }

    /// A refusal removes nothing, whoever made the file that is there.
    #[test]
    fn a_refusal_leaves_a_record_file_someone_else_made() {
        let dir = Dir::new("not-ours");
        let events = dir.events();
        {
            let mut file = ChainedFile::open(&events).unwrap();
            file.append(&row("1")).unwrap();
        }
        // The record file is emptied by someone else: entries with no rows.
        std::fs::write(&events, b"").unwrap();
        let before = both(&events);
        assert!(ChainedFile::open(&events).is_err());
        assert!(events.exists(), "a file this run did not make was removed");
        assert_eq!(both(&events), before);
    }

    /// The file is shortened by something that takes no lock, after this
    /// writer checked it and before it writes. No lock keeps that out, so a
    /// row can still land in the shortened file. The writer finds it out at
    /// that same append, writes no entry for the row, and stops. Here what
    /// is left does not verify.
    #[test]
    fn a_file_shortened_between_the_check_and_the_write_stops_the_writer_at_that_append() {
        type Damage = fn(&Path);
        let empty: Damage = |e| {
            OpenOptions::new()
                .write(true)
                .open(e)
                .unwrap()
                .set_len(0)
                .unwrap()
        };
        let cut: Damage = |e| {
            let file = OpenOptions::new().write(true).open(e).unwrap();
            let len = file.metadata().unwrap().len();
            file.set_len(len - 2).unwrap();
        };
        let companion_cut: Damage = |e| {
            let file = OpenOptions::new()
                .write(true)
                .open(companion_path(e))
                .unwrap();
            let len = file.metadata().unwrap().len();
            file.set_len(len - ENTRY_BYTES as u64).unwrap();
        };
        let grown: Damage = |e| {
            use std::io::Write as _;
            let mut file = OpenOptions::new().append(true).open(e).unwrap();
            file.write_all(b"not a row of this chain\n").unwrap();
        };
        let cases = [
            ("emptied", empty, 0),
            ("cut", cut, 0),
            ("companion", companion_cut, ENTRY_BYTES),
            // Not shorter but longer: bytes no run that takes the lock wrote.
            ("grown", grown, 0),
        ];
        for (name, damage, entries_lost) in cases {
            let dir = Dir::new(&format!("between-{name}"));
            let events = dir.events();
            let mut file = ChainedFile::open(&events).unwrap();
            for n in 1..=3 {
                file.append(&row(&n.to_string())).unwrap();
            }
            let entries_before = std::fs::read(companion_path(&events)).unwrap().len();
            let error = file
                .append_between(&row("4"), &mut || damage(&events))
                .err()
                .unwrap_or_else(|| panic!("{name}: the append passed"));
            let error = format!("{error:#}");
            assert!(
                error.contains("changed while this run was writing"),
                "{name}: {error}"
            );
            assert!(file.stopped(), "{name}");
            // No entry was written for a row whose place is not known.
            let entries_after = std::fs::read(companion_path(&events)).unwrap().len();
            assert_eq!(entries_after, entries_before - entries_lost, "{name}");
            // The damaged pair is never reported intact.
            assert_ne!(checked(&events).finding, Finding::Intact, "{name}");
            // And nothing more is written to either file.
            let data = std::fs::read(&events).unwrap();
            let meta = std::fs::read(companion_path(&events)).unwrap();
            assert!(file.append(&row("5")).is_err(), "{name}");
            assert_eq!(std::fs::read(&events).unwrap(), data, "{name}");
            assert_eq!(
                std::fs::read(companion_path(&events)).unwrap(),
                meta,
                "{name}"
            );
        }
    }

    /// The record file is emptied after its row was written and checked,
    /// right before the entry is written. The entry is then on its way like
    /// the row was in the case above, and may be written. The writer finds
    /// the record file changed at this same append, does not take the new
    /// position, and stops: this may be the last row it ever writes.
    #[test]
    fn a_record_file_shortened_before_the_entry_is_written_stops_the_writer_at_that_append() {
        let dir = Dir::new("before-entry");
        let events = dir.events();
        let mut file = ChainedFile::open(&events).unwrap();
        file.append(&row("1")).unwrap();
        let error = file
            .append_at(&row("2"), &mut || {}, &mut || {
                OpenOptions::new()
                    .write(true)
                    .open(&events)
                    .unwrap()
                    .set_len(0)
                    .unwrap();
            })
            .expect_err("the append passed");
        let error = format!("{error:#}");
        assert!(
            error.contains("changed while this run was writing"),
            "{error}"
        );
        assert!(file.stopped());
        assert_ne!(checked(&events).finding, Finding::Intact);
        let data = std::fs::read(&events).unwrap();
        let meta = std::fs::read(companion_path(&events)).unwrap();
        assert!(file.append(&row("3")).is_err());
        assert_eq!(std::fs::read(&events).unwrap(), data);
        assert_eq!(std::fs::read(companion_path(&events)).unwrap(), meta);
    }

    /// The point between the check and the write changes nothing when
    /// nothing happens there.
    #[test]
    fn an_append_with_nothing_in_between_is_an_ordinary_append() {
        let dir = Dir::new("between-nothing");
        let events = dir.events();
        let mut file = ChainedFile::open(&events).unwrap();
        file.append(&row("1")).unwrap();
        let mut reached = false;
        file.append_between(&row("2"), &mut || reached = true)
            .unwrap();
        assert!(reached && !file.stopped());
        file.append(&row("3")).unwrap();
        let report = checked(&events);
        assert_eq!((report.finding, report.verified), (Finding::Intact, 3));
    }

    /// Someone shortens a file behind a run that is writing to it. Reading
    /// from the run's last position then finds nothing new, which must not
    /// pass for nothing having happened.
    #[test]
    fn a_file_that_became_shorter_stops_the_writer_before_it_appends() {
        fn truncate(path: &Path, by: u64) {
            let file = OpenOptions::new().write(true).open(path).unwrap();
            let len = file.metadata().unwrap().len();
            file.set_len(len - by).unwrap();
        }
        let row_len = row("1").len() as u64;
        type Damage = Box<dyn Fn(&Path)>;
        let cases: Vec<(&str, Damage, &str)> = vec![
            (
                "data",
                Box::new(move |e| truncate(e, row_len)),
                "events file is shorter",
            ),
            (
                "data-part",
                Box::new(move |e| truncate(e, 2)),
                "events file is shorter",
            ),
            (
                "companion",
                Box::new(|e| truncate(&companion_path(e), ENTRY_BYTES as u64)),
                "companion file is shorter",
            ),
            (
                "companion-part",
                Box::new(|e| truncate(&companion_path(e), 5)),
                "companion file is shorter",
            ),
            (
                // The same row cut from both: a pair that verifies on its
                // own, and is no longer the one this run was writing.
                "both",
                Box::new(move |e| {
                    truncate(e, row_len);
                    truncate(&companion_path(e), ENTRY_BYTES as u64);
                }),
                "is shorter",
            ),
            (
                "emptied",
                Box::new(|e| std::fs::write(e, b"").unwrap()),
                "events file is shorter",
            ),
        ];
        for (name, damage, expected) in cases {
            let dir = Dir::new(&format!("shorter-{name}"));
            let events = dir.events();
            let mut file = ChainedFile::open(&events).unwrap();
            for n in 1..=3 {
                file.append(&row(&n.to_string())).unwrap();
            }
            damage(&events);
            let before = both(&events);
            let error = file.append(&row("4")).err().unwrap().to_string();
            assert!(error.contains(expected), "{name}: {error}");
            assert_eq!(both(&events), before, "{name}: appended after the damage");
            assert!(file.stopped(), "{name}");
            // Asked again, it still writes nothing.
            assert!(file.append(&row("5")).is_err());
            assert_eq!(both(&events), before, "{name}: wrote after stopping");
        }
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
