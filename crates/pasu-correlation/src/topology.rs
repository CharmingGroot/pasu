//! What the host observed in one run: processes and what they touched.
//!
//! Every edge here was recorded by the kernel reader. Nothing is inferred.

use std::collections::BTreeSet;

use pasu_events::{Event, Kind, Target};

use crate::Key;

/// A process, by the identity that survives PID reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcessId {
    pub pid: u32,
    pub start_ns: u64,
}

/// An observed relation. `record` is the evidence for it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Edge {
    /// `parent` started `child`.
    Spawned {
        parent: ProcessId,
        child: ProcessId,
        record: Key,
    },
    /// `process` tried to open `path`, as it passed the path.
    Opened {
        process: ProcessId,
        path: String,
        record: Key,
    },
    /// `process` tried to connect to an endpoint.
    Connected {
        process: ProcessId,
        host: String,
        port: u16,
        record: Key,
    },
}

/// The processes of one run and the observed edges between them and their
/// targets. Kept in memory and never merged with another run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Graph {
    /// Ordered, without duplicates.
    pub processes: Vec<ProcessId>,
    /// Ordered, without duplicates.
    pub edges: Vec<Edge>,
}

impl Graph {
    /// Build the graph of the host records of one run.
    pub(crate) fn of(records: &[&Event]) -> Self {
        let mut processes = BTreeSet::new();
        let mut edges = BTreeSet::new();
        for event in records {
            let Some(process) = event.process else {
                continue;
            };
            let process = ProcessId {
                pid: process.pid,
                start_ns: process.start_ns,
            };
            processes.insert(process);
            let record = Key::of(event);
            match (event.kind, &event.target) {
                (Kind::ProcessStart, _) => {
                    if let Some(parent) = event.parent {
                        let parent = ProcessId {
                            pid: parent.pid,
                            start_ns: parent.start_ns,
                        };
                        processes.insert(parent);
                        edges.insert(Edge::Spawned {
                            parent,
                            child: process,
                            record,
                        });
                    }
                }
                (Kind::FileAccess, Some(Target::Path(path))) => {
                    edges.insert(Edge::Opened {
                        process,
                        path: path.clone(),
                        record,
                    });
                }
                (Kind::ConnectAttempt, Some(Target::Endpoint { host, port })) => {
                    edges.insert(Edge::Connected {
                        process,
                        host: host.clone(),
                        port: *port,
                        record,
                    });
                }
                _ => {}
            }
        }
        Self {
            processes: processes.into_iter().collect(),
            edges: edges.into_iter().collect(),
        }
    }
}
