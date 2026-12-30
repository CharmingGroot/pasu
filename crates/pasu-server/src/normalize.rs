//! Connector bundles. The only module that uses moldette.

use std::path::Path;

use crate::event::{Outcome, Raw};

/// One loaded connector bundle.
pub struct Connector {}

#[derive(Debug)]
pub struct ConnectorError(pub String);

impl Connector {
    /// Reads and checks a bundle directory, and runs its examples.
    pub fn load(_directory: &Path) -> Result<Self, ConnectorError> {
        unimplemented!()
    }

    #[must_use]
    pub fn name(&self) -> &str {
        unimplemented!()
    }

    #[must_use]
    pub fn version(&self) -> &str {
        unimplemented!()
    }

    /// Texts of the correlation rule files of the bundle, with their names.
    #[must_use]
    pub fn rules(&self) -> &[(String, String)] {
        unimplemented!()
    }

    /// Divides a request body into records.
    pub fn records(&self, _body: &[u8]) -> Result<Vec<String>, String> {
        unimplemented!()
    }

    /// The id the source gave a record, or `None` if the bundle names none.
    #[must_use]
    pub fn source_id(&self, _record: &str) -> Option<String> {
        unimplemented!()
    }

    #[must_use]
    pub fn normalize(&self, _raw: &Raw) -> Outcome {
        unimplemented!()
    }
}
