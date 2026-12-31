//! Reads the files of a bundle without leaving its directory.

use std::fmt::Display;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use super::{ConnectorError, CLASSIFIER, CONFIGURATION, EXAMPLES, MANIFEST, NAMES};

const MAX_FILE: u64 = 1 << 20;
const MAX_ENTRIES: usize = 64;
const RULES: &str = "rules";
const PLAYBOOKS: &str = "playbooks";
const EXTENSION: &str = "yaml";
/// `events.jsonl` belongs to the bundle and is not read here.
const KNOWN: [&str; 9] = [
    MANIFEST,
    CONFIGURATION,
    CLASSIFIER,
    EXAMPLES,
    NAMES,
    RULES,
    "events.jsonl",
    PLAYBOOKS,
    "README.md",
];

pub(super) struct Files {
    directory: PathBuf,
    root: PathBuf,
}

impl Files {
    pub(super) fn open(directory: &Path) -> Result<Self, ConnectorError> {
        let root = directory
            .canonicalize()
            .map_err(|error| ConnectorError(format!("{}: {error}", directory.display())))?;
        let files = Self {
            directory: directory.to_owned(),
            root,
        };
        // A misspelled `rules` would otherwise load as a bundle without rules.
        if let Some(name) = files
            .entries("")?
            .into_iter()
            .find(|name| !KNOWN.contains(&name.as_str()))
        {
            return Err(files.error(&name, "not a file of a bundle"));
        }
        Ok(files)
    }

    pub(super) fn error(&self, name: &str, reason: impl Display) -> ConnectorError {
        ConnectorError(format!("{}: {reason}", self.directory.join(name).display()))
    }

    pub(super) fn read(&self, name: &str) -> Result<String, ConnectorError> {
        let path = self.resolve(name)?;
        // Checked before it is opened: opening a pipe would wait for a writer.
        let metadata = fs::metadata(&path).map_err(|error| self.error(name, error))?;
        if !metadata.is_file() {
            return Err(self.error(name, "not a regular file"));
        }
        let mut text = String::new();
        File::open(&path)
            .and_then(|file| file.take(MAX_FILE + 1).read_to_string(&mut text))
            .map_err(|error| self.error(name, error))?;
        if text.len() as u64 > MAX_FILE {
            return Err(self.error(name, format!("larger than {MAX_FILE} bytes")));
        }
        Ok(text)
    }

    pub(super) fn read_optional(&self, name: &str) -> Result<Option<String>, ConnectorError> {
        let exists = self.entries("")?.iter().any(|entry| entry == name);
        exists.then(|| self.read(name)).transpose()
    }

    pub(super) fn rules(&self, bundle: &str) -> Result<Vec<(String, String)>, ConnectorError> {
        self.all(RULES, bundle)
    }

    pub(super) fn playbooks(&self, bundle: &str) -> Result<Vec<(String, String)>, ConnectorError> {
        self.all(PLAYBOOKS, bundle)
    }

    /// The files of a directory in the order of their names, which start with
    /// the name of the bundle.
    fn all(&self, directory: &str, bundle: &str) -> Result<Vec<(String, String)>, ConnectorError> {
        if !self.entries("")?.iter().any(|name| name == directory) {
            return Ok(Vec::new());
        }
        self.entries(directory)?
            .into_iter()
            .map(|name| {
                let file = format!("{directory}/{name}");
                if Path::new(&name).extension() != Some(EXTENSION.as_ref()) {
                    return Err(self.error(&file, "the name must end in .yaml"));
                }
                Ok((format!("{bundle}/{file}"), self.read(&file)?))
            })
            .collect()
    }

    /// A link is followed only to a place inside the bundle.
    fn resolve(&self, name: &str) -> Result<PathBuf, ConnectorError> {
        let path = self
            .root
            .join(name)
            .canonicalize()
            .map_err(|error| self.error(name, error))?;
        if !path.starts_with(&self.root) {
            return Err(self.error(name, "leaves the directory of the bundle"));
        }
        Ok(path)
    }

    /// Sorted names, without hidden files.
    fn entries(&self, name: &str) -> Result<Vec<String>, ConnectorError> {
        let directory = self.resolve(name)?;
        let entries = fs::read_dir(directory).map_err(|error| self.error(name, error))?;
        let mut names = Vec::new();
        for (index, entry) in entries.enumerate() {
            if index == MAX_ENTRIES {
                return Err(self.error(name, format!("more than {MAX_ENTRIES} files")));
            }
            let entry = entry.map_err(|error| self.error(name, error))?;
            let entry = entry
                .file_name()
                .into_string()
                .map_err(|_| self.error(name, "a file name is not UTF-8"))?;
            if !entry.starts_with('.') {
                names.push(entry);
            }
        }
        names.sort_unstable();
        Ok(names)
    }
}
