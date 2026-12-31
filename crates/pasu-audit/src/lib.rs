//! pasu-audit — concrete [`AuditSink`] implementations.
//!
//! Layers emit [`AuditRecord`]s through the `pasu_core::AuditSink` trait; this
//! crate provides where they go:
//!   - [`JsonlSink`]  — one JSON object per line (JSONL) to any writer (stderr,
//!     a file, a pipe to a SIEM).
//!   - [`MemorySink`] — collects records in memory (tests, or a UI buffer).
//!
//!   - `OtelSink`     — export each record as an OpenTelemetry span (OTLP),
//!     behind the `otel` feature. pasu exports to your standard observability
//!     stack rather than growing its own dashboard.
//!
//! Design: roadmap.md (M5 observability).

// 이 crate 에는 unsafe 가 필요 없다. 선언해 두면 향후 유입을 컴파일 타임에 막는다.
#![forbid(unsafe_code)]
// 공개 API 문서 누락을 조용히 통과시키지 않는다(crates.io 배포 대상).
#![warn(missing_docs)]
#[cfg(feature = "journal")]
pub mod journal;
#[cfg(feature = "journal")]
pub use journal::{add_journal, JournalError, JournalSink};
#[cfg(feature = "otel")]
pub mod otel;
#[cfg(feature = "otel")]
pub use otel::{add_otel, OtelSink, OtelStats};

use std::io::Write;
use std::sync::Mutex;

use pasu_core::{AuditContext, AuditRecord, AuditSink};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;

/// Writes each audit record as one JSON line (JSONL) to `W`.
pub struct JsonlSink<W: Write + Send> {
    writer: Mutex<W>,
}

impl<W: Write + Send> JsonlSink<W> {
    /// Write one JSON object per line to `writer`.
    pub fn new(writer: W) -> Self {
        Self {
            writer: Mutex::new(writer),
        }
    }

    /// Recover the underlying writer (e.g. to inspect it in tests).
    pub fn into_inner(self) -> W {
        self.writer.into_inner().unwrap()
    }
}

impl JsonlSink<std::io::Stderr> {
    /// A sink that writes JSONL to stderr.
    pub fn stderr() -> Self {
        Self::new(std::io::stderr())
    }
}

impl<W: Write + Send> AuditSink for JsonlSink<W> {
    fn record(&self, record: &AuditRecord) {
        // Best-effort: audit logging must never break the guard path.
        let Ok(mut w) = self.writer.lock() else {
            return;
        };
        if let Ok(line) = serde_json::to_string(record) {
            let _ = writeln!(w, "{line}");
        }
    }
}

/// Hands each record to several sinks, in order.
pub struct Tee(pub Vec<std::sync::Arc<dyn AuditSink>>);

impl AuditSink for Tee {
    fn record(&self, record: &AuditRecord) {
        for sink in &self.0 {
            sink.record(record);
        }
    }

    fn record_with(&self, record: &AuditRecord, context: &AuditContext) {
        for sink in &self.0 {
            sink.record_with(record, context);
        }
    }
}

/// Collects audit records in memory. Useful for tests and as a small UI buffer.
#[derive(Default)]
pub struct MemorySink {
    records: Mutex<Vec<AuditRecord>>,
}

impl MemorySink {
    /// A snapshot of the records collected so far.
    pub fn records(&self) -> Vec<AuditRecord> {
        self.records.lock().unwrap().clone()
    }
}

impl AuditSink for MemorySink {
    fn record(&self, record: &AuditRecord) {
        self.records.lock().unwrap().push(record.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pasu_core::{Event, EventKind, Verdict};

    fn tool_deny() -> AuditRecord {
        let ev = Event {
            kind: EventKind::ToolCall {
                name: "rm_rf".into(),
                input: "{}".into(),
            },
        };
        AuditRecord::new("proxy-tool", &ev, &Verdict::Deny("destructive".into()))
    }

    fn egress_allow() -> AuditRecord {
        let ev = Event {
            kind: EventKind::Egress {
                host: "api.openai.com".into(),
                port: 443,
            },
        };
        AuditRecord::new("egress", &ev, &Verdict::Allow)
    }

    #[test]
    fn jsonl_writes_one_json_line_per_record() {
        let sink = JsonlSink::new(Vec::<u8>::new());
        sink.record(&tool_deny());
        sink.record(&egress_allow());
        let out = String::from_utf8(sink.into_inner()).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\"verdict\":\"deny\""));
        assert!(lines[0].contains("\"subject\":\"rm_rf\""));
        assert!(lines[1].contains("\"verdict\":\"allow\""));
        assert!(lines[1].contains("api.openai.com:443"));
    }

    #[test]
    fn a_call_identifier_is_not_written_to_the_four_field_line() {
        let sink = JsonlSink::new(Vec::<u8>::new());
        sink.record(&tool_deny().with_call(Some("call_1")));
        let out = String::from_utf8(sink.into_inner()).unwrap();
        assert_eq!(
            out.trim_end(),
            r#"{"layer":"proxy-tool","subject":"rm_rf","verdict":"deny","reason":"destructive"}"#
        );
    }

    #[test]
    fn tee_hands_every_record_to_every_sink() {
        let (a, b) = (
            std::sync::Arc::new(MemorySink::default()),
            std::sync::Arc::new(MemorySink::default()),
        );
        let tee = Tee(vec![a.clone(), b.clone()]);
        tee.record(&tool_deny());
        tee.record(&egress_allow());
        assert_eq!(a.records().len(), 2);
        assert_eq!(b.records()[1].subject, "api.openai.com:443");
    }

    #[test]
    fn tee_passes_the_context_to_sinks_that_read_it() {
        #[derive(Default)]
        struct Contexts(Mutex<Vec<bool>>);
        impl AuditSink for Contexts {
            fn record(&self, _record: &AuditRecord) {
                self.0.lock().unwrap().push(false);
            }
            fn record_with(&self, _record: &AuditRecord, _context: &AuditContext) {
                self.0.lock().unwrap().push(true);
            }
        }
        let (reads, plain) = (
            std::sync::Arc::new(Contexts::default()),
            std::sync::Arc::new(MemorySink::default()),
        );
        let tee = Tee(vec![reads.clone(), plain.clone()]);
        tee.record_with(&tool_deny(), &AuditContext::default());
        tee.record(&tool_deny());
        assert_eq!(*reads.0.lock().unwrap(), [true, false]);
        // A sink without the method receives each record once either way.
        assert_eq!(plain.records().len(), 2);
    }

    #[test]
    fn memory_sink_collects_records() {
        let sink = MemorySink::default();
        sink.record(&tool_deny());
        sink.record(&egress_allow());
        let recs = sink.records();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].subject, "rm_rf");
        assert_eq!(recs[1].subject, "api.openai.com:443");
    }
}
