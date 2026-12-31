//! [`OtelSink`] — export each verdict as an OpenTelemetry span (OTLP).
//!
//! pasu does not grow its own observability backend; it emits to the standard
//! and lets the user's stack (Grafana/Tempo/Jaeger/Loki) render it. Each
//! [`AuditRecord`] becomes one span: name = layer, attributes = verdict / subject
//! / reason / layer (+ best-effort tool|host).
//!
//! Spans are sent over OTLP/HTTP with protobuf bodies. No async runtime is
//! needed: a thread of the SDK sends them in batches.
//!
//! **Observability is not on the guard's critical path.** A missing/erroring
//! collector never blocks or changes a verdict. The spans it did not take are
//! dropped and counted. (fail-closed applies to the *decision*, never to
//! *telemetry*.)

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use opentelemetry::trace::{Span, Status, Tracer, TracerProvider as _};
use opentelemetry::KeyValue;
use opentelemetry_otlp::{Protocol, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::trace::{SdkTracerProvider, SpanData, SpanExporter};
use opentelemetry_sdk::Resource;
use pasu_core::{AuditRecord, AuditSink, VerdictKind};

const SERVICE_NAME: &str = "pasu";
const TRACER_NAME: &str = "pasu-audit";
const TRACES_PATH: &str = "/v1/traces";

type BuildError = Box<dyn std::error::Error + Send + Sync>;

/// An [`AuditSink`] that emits each record as an OTLP span.
pub struct OtelSink {
    provider: SdkTracerProvider,
    recorded: AtomicU64,
    sent: Arc<AtomicU64>,
}

/// What became of the records of an [`OtelSink`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct OtelStats {
    /// The receiver confirmed the batch they were in.
    pub sent: u64,
    /// The receiver could not be reached or refused them, or they came faster
    /// than they could be sent.
    pub lost: u64,
}

/// Add an [`OtelSink`] to the sinks a guard already writes to.
///
/// Returns the combined sink for the guard and the exporter itself, which the
/// caller keeps to [`OtelSink::finish`] on shutdown. `token_file` holds the
/// bearer token for the receiver.
///
/// # Errors
/// The token file cannot be read or holds no usable token, or see
/// [`OtelSink::with_token`].
pub fn add_otel(
    existing: Option<Arc<dyn AuditSink>>,
    endpoint: &str,
    token_file: Option<&Path>,
) -> Result<(Arc<dyn AuditSink>, Arc<OtelSink>), BuildError> {
    let token = token_file
        .map(|path| {
            std::fs::read_to_string(path)
                .map_err(|error| format!("read the token file {}: {error}", path.display()))
        })
        .transpose()?;
    let otel = Arc::new(OtelSink::with_token(
        Some(endpoint),
        token.as_deref().map(str::trim),
    )?);
    let mut sinks: Vec<Arc<dyn AuditSink>> = existing.into_iter().collect();
    sinks.push(otel.clone());
    Ok((Arc::new(crate::Tee(sinks)), otel))
}

impl OtelSink {
    /// Build a sink exporting to `endpoint`, or to the standard
    /// `OTEL_EXPORTER_OTLP_ENDPOINT` when `endpoint` is `None`.
    ///
    /// The endpoint is the base URL of the receiver, for example
    /// `http://localhost:4318`. `/v1/traces` is added to it.
    ///
    /// # Errors
    /// The endpoint is not a URL or the HTTP client cannot be built. A
    /// receiver that does not answer is no error.
    pub fn new(endpoint: Option<&str>) -> Result<Self, BuildError> {
        Self::with_token(endpoint, None)
    }

    /// As [`OtelSink::new`], sending `token` as the bearer token of each
    /// request.
    ///
    /// # Errors
    /// As [`OtelSink::new`], and when the token is empty or has a character
    /// that a header cannot carry.
    pub fn with_token(endpoint: Option<&str>, token: Option<&str>) -> Result<Self, BuildError> {
        let mut builder = opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary);
        if let Some(endpoint) = endpoint {
            let base = endpoint.trim_end_matches('/');
            if !base.starts_with("http://") && !base.starts_with("https://") {
                return Err("the OTLP endpoint must start with http:// or https://".into());
            }
            builder = builder.with_endpoint(format!("{base}{TRACES_PATH}"));
        }
        if let Some(token) = token {
            if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
                return Err(
                    "the OTLP token is empty or has a character that is not visible".into(),
                );
            }
            builder = builder.with_headers(HashMap::from([(
                "authorization".to_owned(),
                format!("Bearer {token}"),
            )]));
        }

        let sent = Arc::new(AtomicU64::new(0));
        let provider = SdkTracerProvider::builder()
            .with_batch_exporter(Counted {
                exporter: builder.build()?,
                sent: sent.clone(),
                failing: AtomicBool::new(false),
            })
            .with_resource(Resource::builder().with_service_name(SERVICE_NAME).build())
            .build();
        Ok(Self {
            provider,
            recorded: AtomicU64::new(0),
            sent,
        })
    }

    /// Send what is buffered, waiting a few seconds at most, and report the
    /// totals. Records that come later are lost.
    pub fn finish(&self) -> OtelStats {
        self.shutdown();
        let sent = self.sent.load(Ordering::Relaxed);
        OtelStats {
            sent,
            lost: self.recorded.load(Ordering::Relaxed).saturating_sub(sent),
        }
    }

    /// Flush any buffered spans. Best-effort.
    pub fn shutdown(&self) {
        // An error is either a second call or spans that `finish` counts.
        let _ = self.provider.shutdown();
    }
}

/// Counts the spans that arrived, and logs when the receiver stops and starts
/// to take them.
struct Counted {
    exporter: opentelemetry_otlp::SpanExporter,
    sent: Arc<AtomicU64>,
    failing: AtomicBool,
}

/// Without the exporter, whose headers hold the token.
impl std::fmt::Debug for Counted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Counted").finish_non_exhaustive()
    }
}

impl SpanExporter for Counted {
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        let spans = batch.len() as u64;
        let result = self.exporter.export(batch).await;
        let failed = result.is_err();
        if !failed {
            self.sent.fetch_add(spans, Ordering::Relaxed);
        }
        if self.failing.swap(failed, Ordering::Relaxed) != failed {
            match &result {
                Err(error) => log::error!("pasu otel: verdicts are not arriving: {error}"),
                Ok(()) => log::warn!("pasu otel: verdicts are arriving again"),
            }
        }
        result
    }

    fn shutdown_with_timeout(&self, timeout: std::time::Duration) -> OTelSdkResult {
        self.exporter.shutdown_with_timeout(timeout)
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.exporter.force_flush()
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.exporter.set_resource(resource);
    }
}

/// Map a record to OTel span attributes (pure — unit-tested without an exporter).
fn attributes(record: &AuditRecord) -> Vec<KeyValue> {
    let verdict = match record.verdict {
        VerdictKind::Allow => "allow",
        VerdictKind::Deny => "deny",
        VerdictKind::Ask => "ask",
    };
    let mut attrs = vec![
        KeyValue::new("pasu.layer", record.layer.clone()),
        KeyValue::new("pasu.verdict", verdict),
        KeyValue::new("pasu.subject", record.subject.clone()),
    ];
    // Best-effort split: egress subjects are "host:port"; tool subjects are names.
    if record.layer.contains("egress") && record.subject.contains(':') {
        attrs.push(KeyValue::new("pasu.host", record.subject.clone()));
    } else {
        attrs.push(KeyValue::new("pasu.tool", record.subject.clone()));
    }
    if let Some(reason) = &record.reason {
        attrs.push(KeyValue::new("pasu.reason", reason.clone()));
    }
    attrs
}

impl AuditSink for OtelSink {
    fn record(&self, record: &AuditRecord) {
        // Create + end one span per decision. The batch processor exports it in
        // the background; any collector error is the SDK's problem, not ours.
        self.recorded.fetch_add(1, Ordering::Relaxed);
        let tracer = self.provider.tracer(TRACER_NAME);
        let mut span = tracer
            .span_builder(record.layer.clone())
            .with_attributes(attributes(record))
            .start(&tracer);
        if record.verdict == VerdictKind::Deny {
            span.set_status(Status::error("denied"));
        }
        span.end();
    }
}

impl Drop for OtelSink {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pasu_core::{Event, EventKind, Verdict};

    fn rec_tool_deny() -> AuditRecord {
        let ev = Event {
            kind: EventKind::ToolCall {
                name: "transfer_funds".into(),
                input: "{}".into(),
            },
        };
        AuditRecord::new("proxy-tool", &ev, &Verdict::Deny("needs approval".into()))
    }

    fn rec_egress_allow() -> AuditRecord {
        let ev = Event {
            kind: EventKind::Egress {
                host: "api.openai.com".into(),
                port: 443,
            },
        };
        AuditRecord::new("egress", &ev, &Verdict::Allow)
    }

    fn get<'a>(attrs: &'a [KeyValue], key: &str) -> Option<&'a opentelemetry::Value> {
        attrs
            .iter()
            .find(|kv| kv.key.as_str() == key)
            .map(|kv| &kv.value)
    }

    #[test]
    fn tool_deny_maps_to_attributes() {
        let a = attributes(&rec_tool_deny());
        assert_eq!(get(&a, "pasu.verdict").unwrap().as_str(), "deny");
        assert_eq!(get(&a, "pasu.layer").unwrap().as_str(), "proxy-tool");
        assert_eq!(get(&a, "pasu.tool").unwrap().as_str(), "transfer_funds");
        assert_eq!(get(&a, "pasu.reason").unwrap().as_str(), "needs approval");
        assert!(get(&a, "pasu.host").is_none());
    }

    #[test]
    fn egress_allow_maps_host_and_no_reason() {
        let a = attributes(&rec_egress_allow());
        assert_eq!(get(&a, "pasu.verdict").unwrap().as_str(), "allow");
        assert_eq!(get(&a, "pasu.host").unwrap().as_str(), "api.openai.com:443");
        assert!(get(&a, "pasu.reason").is_none());
    }

    /// Answers `answers` requests in turn and returns what they were.
    fn receiver(
        answers: &'static [&'static str],
    ) -> (String, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}/base/", listener.local_addr().unwrap());
        let requests = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for answer in answers {
                let (mut stream, _) = listener.accept().unwrap();
                let mut bytes = Vec::new();
                let mut part = [0; 4096];
                loop {
                    let read = stream.read(&mut part).unwrap();
                    bytes.extend_from_slice(&part[..read]);
                    let text = String::from_utf8_lossy(&bytes).to_lowercase();
                    let length = text
                        .split_once("content-length: ")
                        .and_then(|(_, rest)| rest.split_once("\r\n")?.0.parse::<usize>().ok());
                    let head = bytes.windows(4).position(|end| end == b"\r\n\r\n");
                    if read == 0
                        || head
                            .zip(length)
                            .is_some_and(|(h, l)| bytes.len() >= h + 4 + l)
                    {
                        break;
                    }
                }
                write!(
                    stream,
                    "HTTP/1.1 {answer}\r\ncontent-type: application/x-protobuf\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                )
                .unwrap();
                requests.push(String::from_utf8_lossy(&bytes).into_owned());
            }
            requests
        });
        (address, requests)
    }

    #[test]
    fn spans_arrive_as_protobuf_over_http_with_the_token() {
        let (address, requests) = receiver(&["200 OK"]);
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "secret-token\n").unwrap();
        let (sink, otel) = add_otel(None, &address, Some(file.path())).unwrap();
        sink.record(&rec_tool_deny());
        sink.record(&rec_egress_allow());
        assert_eq!(otel.finish(), OtelStats { sent: 2, lost: 0 });

        let request = &requests.join().unwrap()[0];
        assert!(
            request.starts_with("POST /base/v1/traces HTTP/1.1"),
            "{request}"
        );
        assert!(request.contains("authorization: Bearer secret-token\r\n"));
        assert!(request.contains("content-type: application/x-protobuf\r\n"));
        for text in ["service.name", "pasu.verdict", "deny", "transfer_funds"] {
            assert!(request.contains(text), "{text}");
        }
        // Later records are lost and a second end changes nothing.
        sink.record(&rec_tool_deny());
        assert_eq!(otel.finish(), OtelStats { sent: 2, lost: 1 });
    }

    #[test]
    fn refused_spans_are_counted() {
        let (address, requests) = receiver(&["401 Unauthorized"]);
        let sink = OtelSink::new(Some(&address)).unwrap();
        sink.record(&rec_tool_deny());
        assert_eq!(sink.finish(), OtelStats { sent: 0, lost: 1 });
        assert!(!requests.join().unwrap()[0].contains("authorization"));
    }

    #[test]
    fn a_bad_endpoint_or_token_is_refused() {
        assert!(OtelSink::new(Some("localhost:4318")).is_err());
        for token in ["", "two words", "line\nbreak"] {
            assert!(OtelSink::with_token(Some("http://127.0.0.1:1"), Some(token)).is_err());
        }
        let missing = Path::new("/nonexistent/token");
        assert!(add_otel(None, "http://127.0.0.1:1", Some(missing)).is_err());
    }

    /// Also inside an async runtime, which the program that owns a guard has.
    #[tokio::test]
    async fn record_does_not_block_when_the_collector_is_absent() {
        let sink = OtelSink::new(Some("http://127.0.0.1:9")).expect("builds without a receiver");
        let started = std::time::Instant::now();
        for _ in 0..10_000 {
            sink.record(&rec_tool_deny());
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(sink.finish().lost, 10_000);
    }
}
