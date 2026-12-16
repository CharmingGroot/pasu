//! Test-only composition root for the approval contract, outside every
//! package's dependency graph.
//!
//! [`legacy`] is an embedder's code written before approvals had a request
//! key and a structured answer. It uses nothing newer, so compiling this
//! crate is the source compatibility check. The tests then compare what such
//! code decides and records now with what it did, and drive the whole path
//! (guard, approval console, journal, replay) the way a deployment wires it.

pub mod legacy {
    use std::future::Future;
    use std::sync::Mutex;

    use pasu_core::{Approver, AuditRecord, AuditSink};

    /// An approver that implements `approve` and nothing else.
    pub struct Scripted(pub bool);

    impl Approver for Scripted {
        fn approve(&self, _reason: &str) -> impl Future<Output = bool> + Send {
            std::future::ready(self.0)
        }
    }

    /// A sink that implements `record` and nothing else, and keeps the JSON
    /// line a JSONL sink would write.
    #[derive(Default)]
    pub struct Lines(pub Mutex<Vec<String>>);

    impl AuditSink for Lines {
        fn record(&self, record: &AuditRecord) {
            if let Ok(line) = serde_json::to_string(record) {
                self.0.lock().unwrap().push(line);
            }
        }
    }
}
