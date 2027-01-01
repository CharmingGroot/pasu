//! The files of a bundle: read from its directory, never from outside of it,
//! or from the store.

use std::collections::BTreeMap;
use std::fmt::Display;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{ConnectorError, CLASSIFIER, CONFIGURATION, EXAMPLES, MANIFEST, NAMES};

const MAX_FILE: u64 = 1 << 20;
const MAX_ENTRIES: usize = 64;
const MAX_NAME: usize = 64;
const RULES: &str = "rules";
const PLAYBOOKS: &str = "playbooks";
const DIRECTORIES: [&str; 2] = [RULES, PLAYBOOKS];
const EXTENSION: &str = ".yaml";
const SINGLE: [&str; 5] = [MANIFEST, CONFIGURATION, CLASSIFIER, EXAMPLES, NAMES];
/// Belong to a bundle and are not read.
const OTHER: [&str; 2] = ["events.jsonl", "README.md"];

/// The texts of a bundle by their paths, such as `rules/logins.yaml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(transparent)]
pub struct Files(BTreeMap<String, String>);

impl Files {
    /// Reads a directory. What the texts say is not checked.
    pub fn open(directory: &Path) -> Result<Self, ConnectorError> {
        let root = directory
            .canonicalize()
            .map_err(|error| ConnectorError::new(None, error))?;
        let root = Directory(root);
        let mut files = Self::default();
        for name in root.entries("")? {
            if SINGLE.contains(&name.as_str()) {
                files.0.insert(name.clone(), root.read(&name)?);
            } else if DIRECTORIES.contains(&name.as_str()) {
                for file in root.entries(&name)? {
                    let path = format!("{name}/{file}");
                    if !file.ends_with(EXTENSION) {
                        return Err(error(&path, "the name must end in .yaml"));
                    }
                    let text = root.read(&path)?;
                    files.0.insert(path, text);
                }
            } else if !OTHER.contains(&name.as_str()) {
                // A misspelled `rules` would otherwise load as a bundle without rules.
                return Err(error(&name, "not a file of a bundle"));
            }
        }
        Ok(files)
    }

    /// Takes texts that did not come from a directory, with the same limits.
    pub fn new(texts: BTreeMap<String, String>) -> Result<Self, ConnectorError> {
        for (path, text) in &texts {
            let is_known = SINGLE.contains(&path.as_str())
                || path.split_once('/').is_some_and(|(directory, name)| {
                    DIRECTORIES.contains(&directory) && is_file_name(name)
                });
            if !is_known {
                return Err(error(path, "not a file of a bundle"));
            }
            if text.len() as u64 > MAX_FILE {
                return Err(error(path, format!("larger than {MAX_FILE} bytes")));
            }
        }
        for directory in DIRECTORIES {
            let prefix = format!("{directory}/");
            if texts
                .keys()
                .filter(|path| path.starts_with(&prefix))
                .count()
                > MAX_ENTRIES
            {
                return Err(error(directory, format!("more than {MAX_ENTRIES} files")));
            }
        }
        Ok(Self(texts))
    }

    /// The name of the connector, as far as `connector.yaml` can be read.
    pub fn name(&self) -> Result<String, ConnectorError> {
        #[derive(Deserialize)]
        struct Named {
            name: String,
        }
        yaml_serde::from_str(self.text(MANIFEST)?)
            .map(|named: Named| named.name)
            .map_err(|reason| error(MANIFEST, reason))
    }

    #[must_use]
    pub fn texts(&self) -> &BTreeMap<String, String> {
        &self.0
    }

    /// A connector without files was removed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The paths that are not the same in both, sorted.
    #[must_use]
    pub fn changed(&self, other: &Self) -> Vec<String> {
        let gone = other.0.keys().filter(|path| !self.0.contains_key(*path));
        let here = self.0.iter();
        let here = here.filter(|(path, text)| other.0.get(*path) != Some(*text));
        let mut paths: Vec<_> = gone.chain(here.map(|(path, _)| path)).cloned().collect();
        paths.sort_unstable();
        paths
    }

    /// Writes the files to a directory that must not exist.
    pub fn write(&self, directory: &Path) -> std::io::Result<()> {
        fs::create_dir(directory)?;
        for (path, text) in &self.0 {
            let path = directory.join(path);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(path, text)?;
        }
        Ok(())
    }

    pub(super) fn text(&self, path: &str) -> Result<&str, ConnectorError> {
        self.optional(path)
            .ok_or_else(|| error(path, "the file is missing"))
    }

    pub(super) fn optional(&self, path: &str) -> Option<&str> {
        self.0.get(path).map(String::as_str)
    }

    /// The rule files in the order of their names, which start with the name
    /// of the bundle.
    pub(super) fn rules(&self, bundle: &str) -> Vec<(String, String)> {
        self.all(RULES, bundle)
    }

    pub(super) fn playbooks(&self, bundle: &str) -> Vec<(String, String)> {
        self.all(PLAYBOOKS, bundle)
    }

    fn all(&self, directory: &str, bundle: &str) -> Vec<(String, String)> {
        let files = self.0.iter();
        files
            .filter(|(path, _)| path.starts_with(&format!("{directory}/")))
            .map(|(path, text)| (format!("{bundle}/{path}"), text.clone()))
            .collect()
    }
}

/// A name that no system reads as anything but a file in its directory.
fn is_file_name(name: &str) -> bool {
    let stem = name.strip_suffix(EXTENSION);
    stem.is_some_and(|stem| {
        (1..=MAX_NAME).contains(&stem.len())
            && !stem.starts_with(['.', '-'])
            && stem
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    })
}

pub(super) fn error(path: &str, reason: impl Display) -> ConnectorError {
    ConnectorError::new(Some(path), reason)
}

struct Directory(PathBuf);

impl Directory {
    fn read(&self, name: &str) -> Result<String, ConnectorError> {
        let path = self.resolve(name)?;
        // Checked before it is opened: opening a pipe would wait for a writer.
        let metadata = fs::metadata(&path).map_err(|reason| error(name, reason))?;
        if !metadata.is_file() {
            return Err(error(name, "not a regular file"));
        }
        let mut text = String::new();
        File::open(&path)
            .and_then(|file| file.take(MAX_FILE + 1).read_to_string(&mut text))
            .map_err(|reason| error(name, reason))?;
        if text.len() as u64 > MAX_FILE {
            return Err(error(name, format!("larger than {MAX_FILE} bytes")));
        }
        Ok(text)
    }

    /// A link is followed only to a place inside the bundle.
    fn resolve(&self, name: &str) -> Result<PathBuf, ConnectorError> {
        let path = self.0.join(name).canonicalize();
        let path = path.map_err(|reason| error(name, reason))?;
        if !path.starts_with(&self.0) {
            return Err(error(name, "leaves the directory of the bundle"));
        }
        Ok(path)
    }

    /// Sorted names, without hidden files.
    fn entries(&self, name: &str) -> Result<Vec<String>, ConnectorError> {
        let entries = fs::read_dir(self.resolve(name)?).map_err(|reason| error(name, reason))?;
        let mut names = Vec::new();
        for (index, entry) in entries.enumerate() {
            if index == MAX_ENTRIES {
                return Err(error(name, format!("more than {MAX_ENTRIES} files")));
            }
            let entry = entry.map_err(|reason| error(name, reason))?;
            let entry = entry
                .file_name()
                .into_string()
                .map_err(|_| error(name, "a file name is not UTF-8"))?;
            if !entry.starts_with('.') {
                names.push(entry);
            }
        }
        names.sort_unstable();
        Ok(names)
    }
}
