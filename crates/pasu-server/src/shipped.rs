//! The bundles that come with the server, to add a connector from.

use std::sync::LazyLock;

use crate::normalize::{Connector, Files};

/// The files of one bundle by their paths.
type Texts = &'static [(&'static str, &'static str)];

macro_rules! bundle {
    ($name:literal: $($file:literal),+) => {
        &[$(($file, include_str!(concat!("../connectors/", $name, "/", $file)))),+]
    };
}

const BUNDLES: &[Texts] = &[
    bundle!("agent-activity": "classifier.yaml", "connector.yaml", "examples.yaml", "names.yaml", "normalize.yaml", "playbooks/credentials.yaml", "rules/credentials.yaml"),
    bundle!("asset-list": "connector.yaml", "examples.yaml", "names.yaml", "normalize.yaml"),
    bundle!("generic-alert": "classifier.yaml", "connector.yaml", "examples.yaml", "names.yaml", "normalize.yaml", "playbooks/login.yaml", "rules/logins.yaml"),
    bundle!("otel-agent": "classifier.yaml", "connector.yaml", "examples.yaml", "names.yaml", "normalize.yaml"),
    bundle!("pasu-decisions": "classifier.yaml", "connector.yaml", "examples.yaml", "names.yaml", "normalize.yaml", "playbooks/denials.yaml", "rules/denials.yaml"),
    bundle!("wazuh": "classifier.yaml", "connector.yaml", "examples.yaml", "names.yaml", "normalize.yaml", "playbooks/login.yaml", "playbooks/web.yaml", "rules/logins.yaml", "rules/web.yaml"),
];

static CONNECTORS: LazyLock<Vec<Connector>> = LazyLock::new(|| {
    let read = |texts: &Texts| {
        let texts = texts.iter().copied();
        let texts = texts.map(|(path, text)| (path.to_owned(), text.to_owned()));
        Files::new(texts.collect()).and_then(Connector::read).ok()
    };
    BUNDLES.iter().filter_map(read).collect()
});

/// In the order of their names.
#[must_use]
pub fn connectors() -> &'static [Connector] {
    &CONNECTORS
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use super::*;

    #[test]
    fn every_bundle_of_the_directory_is_shipped_as_it_is() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("connectors");
        let bundles = std::fs::read_dir(directory).unwrap();
        let bundles = bundles.map(|one| Files::open(&one.unwrap().path()).unwrap());
        let of = |files: &Files| (files.name().unwrap(), files.texts().clone());
        let expected: BTreeMap<_, _> = bundles.map(|files| of(&files)).collect();
        let shipped = connectors().iter().map(|one| of(one.files()));
        assert_eq!(shipped.collect::<BTreeMap<_, _>>(), expected);
    }
}
