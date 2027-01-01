//! Whether there is a newer version of this app to download. Only this asks
//! another place than the server, and it says nothing about the person.

use std::fmt;
use std::process::Command;
use std::time::Duration;

use serde::Deserialize;
use ureq::Agent;

use crate::server::Problem;

/// The newest release that is no draft and no trial.
const LATEST: &str = "https://api.github.com/repos/CharmingGroot/pasu/releases/latest";
const PAGE: &str = "https://github.com/CharmingGroot/pasu/releases/tag/";
const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ANSWER: u64 = 1024 * 1024;
/// How the files end that install the app on this system. A release can be
/// without one.
const FILES: &[&str] = if cfg!(target_os = "macos") {
    &[".dmg"]
} else if cfg!(target_os = "windows") {
    &[".msi", ".exe"]
} else {
    &[".AppImage", ".deb", ".rpm"]
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version([u64; 3]);

impl Version {
    /// Nothing but numbers: the text becomes a part of an address.
    fn read(text: &str) -> Option<Self> {
        let mut parts = text.split('.').map(|part| {
            let digits = part.bytes().all(|byte| byte.is_ascii_digit());
            digits.then(|| part.parse().ok()).flatten()
        });
        let version = [parts.next()??, parts.next()??, parts.next()??];
        parts.next().is_none().then_some(Self(version))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [major, minor, patch] = self.0;
        write!(out, "{major}.{minor}.{patch}")
    }
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
}

/// The newest version, when it is newer than this app.
pub fn newer() -> Result<Option<Version>, Problem> {
    let own = Version::read(env!("CARGO_PKG_VERSION"));
    Ok(newest(LATEST)?.filter(|version| Some(*version) > own))
}

/// The newest version that has a file for this system.
fn newest(address: &str) -> Result<Option<Version>, Problem> {
    let agent: Agent = Agent::config_builder()
        .http_status_as_error(false)
        .https_only(address.starts_with("https:"))
        .timeout_global(Some(TIMEOUT))
        .user_agent("pasu-app")
        .build()
        .into();
    let mut answer = agent
        .get(address)
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|_| Problem::Unreachable)?;
    match answer.status().as_u16() {
        200 => {}
        // No release at all.
        404 => return Ok(None),
        _ => return Err(Problem::Failed),
    }
    let text = answer
        .body_mut()
        .with_config()
        .limit(MAX_ANSWER)
        .read_to_string()
        .map_err(|_| Problem::Failed)?;
    let release: Release = serde_json::from_str(&text).map_err(|_| Problem::Failed)?;
    let fits = |asset: &Asset| FILES.iter().any(|end| asset.name.ends_with(end));
    if !release.assets.iter().any(fits) {
        return Ok(None);
    }
    Ok(release.tag_name.strip_prefix('v').and_then(Version::read))
}

/// Opens the page of a version in the browser of the person.
pub fn open_page(version: Version) -> Result<(), Problem> {
    let mut command = if cfg!(target_os = "macos") {
        Command::new("/usr/bin/open")
    } else if cfg!(target_os = "windows") {
        let mut command = Command::new("rundll32");
        command.arg("url.dll,FileProtocolHandler");
        command
    } else {
        Command::new("xdg-open")
    };
    match command.arg(format!("{PAGE}v{version}")).status() {
        Ok(status) if status.success() => Ok(()),
        _ => Err(Problem::Failed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::tests::answer;

    #[test]
    fn a_version_is_three_numbers() {
        let read = |text| Version::read(text).map(|version| version.to_string());
        assert_eq!(read("0.10.2").as_deref(), Some("0.10.2"));
        for text in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.3-rc.1",
            "1.2.+3",
            "1..3",
            "1.2.3/x",
        ] {
            assert_eq!(read(text), None, "{text}");
        }
        assert!(Version::read("0.10.0") > Version::read("0.9.9"));
        assert!(Version::read(env!("CARGO_PKG_VERSION")).is_some());
    }

    #[test]
    fn only_a_release_with_a_file_for_this_system_counts() {
        let file = format!("pasu_9.0.0{}", FILES[0]);
        let with = format!(r#"200 {{"tag_name":"v9.0.0","assets":[{{"name":"{file}"}}]}}"#);
        let trial = with.replace("v9.0.0", "v9.0.0-rc.1");
        for (given, expected) in [
            (with, Ok(Some(Version([9, 0, 0])))),
            (trial, Ok(None)),
            (
                r#"200 {"tag_name":"v9.0.0","assets":[{"name":"pasu.txt"}]}"#.to_owned(),
                Ok(None),
            ),
            ("404 {}".to_owned(), Ok(None)),
            ("403 {}".to_owned(), Err(Problem::Failed)),
            ("200 <html>".to_owned(), Err(Problem::Failed)),
        ] {
            let (address, asked) = answer(vec![String::leak(given.clone())]);
            assert_eq!(newest(&address), expected, "{given}");
            let asked = asked.join().unwrap().remove(0).to_ascii_lowercase();
            assert!(asked.contains("user-agent: pasu-app\r\n"), "{asked}");
        }
    }
}
