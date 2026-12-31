//! OTLP/HTTP: the logs and spans of a request as JSON records.
//!
//! <https://opentelemetry.io/docs/specs/otlp/#otlphttp>
//!
//! A request groups its records by resource and scope. Each record is stored
//! alone, so it repeats what the group said about it.

use std::io::Read;

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use flate2::read::MultiGzDecoder;
use opentelemetry_proto::tonic::collector::logs::v1::{
    ExportLogsPartialSuccess, ExportLogsServiceRequest, ExportLogsServiceResponse,
};
use opentelemetry_proto::tonic::collector::trace::v1::{
    ExportTracePartialSuccess, ExportTraceServiceRequest, ExportTraceServiceResponse,
};
use opentelemetry_proto::tonic::common::v1::any_value::Value as Any;
use opentelemetry_proto::tonic::common::v1::{AnyValue, InstrumentationScope, KeyValue};
use opentelemetry_proto::tonic::logs::v1::LogRecord;
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{span, status::StatusCode as SpanStatus, Span};
use prost::Message;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::ingest::hex;

/// Of a body, before and after it is decompressed.
pub const MAX_BODY: usize = 8 * 1024 * 1024;
/// Of one request. A record repeats its resource, so the size of the request
/// alone does not limit what is stored.
const MAX_RECORDS: usize = 10_000;
const MAX_STORED: usize = 64 * 1024 * 1024;
const MAX_RECORD_LEN: usize = 1 << 20;
/// Names a log record: <https://opentelemetry.io/docs/specs/semconv/registry/attributes/log/>
const LOG_ID: &str = "log.record.uid";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    Logs,
    Traces,
}

/// How the body of a request is written. The answer is written the same way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Protobuf,
    Json,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Unusable {
    TooLarge(&'static str),
    Unreadable(&'static str),
    Unsupported(&'static str),
}

/// The records of a request with their positions in it.
#[derive(Debug, Default)]
pub struct Records {
    pub records: Vec<(usize, String)>,
    /// Records that are too long to store.
    pub rejected: usize,
}

impl Encoding {
    pub fn of(headers: &HeaderMap) -> Option<Self> {
        let value = headers.get(header::CONTENT_TYPE)?.to_str().ok()?;
        let media = value.split(';').next()?.trim().to_ascii_lowercase();
        match media.as_str() {
            "application/x-protobuf" => Some(Self::Protobuf),
            "application/json" => Some(Self::Json),
            _ => None,
        }
    }

    fn answer(self, status: StatusCode, protobuf: Vec<u8>, json: &Value) -> Response {
        let (media, body) = match self {
            Self::Protobuf => ("application/x-protobuf", protobuf),
            Self::Json => ("application/json", json.to_string().into_bytes()),
        };
        let media = [(header::CONTENT_TYPE, HeaderValue::from_static(media))];
        (status, media, body).into_response()
    }

    /// `rejected` records must not be sent again.
    pub fn success(self, signal: Signal, rejected: usize) -> Response {
        const REASON: &str = "records are too long, or have the id of another record";
        let count = i64::try_from(rejected).unwrap_or(i64::MAX);
        let (protobuf, name) = match signal {
            Signal::Logs => (
                ExportLogsServiceResponse {
                    partial_success: (rejected > 0).then(|| ExportLogsPartialSuccess {
                        rejected_log_records: count,
                        error_message: REASON.to_owned(),
                    }),
                }
                .encode_to_vec(),
                "rejectedLogRecords",
            ),
            Signal::Traces => (
                ExportTraceServiceResponse {
                    partial_success: (rejected > 0).then(|| ExportTracePartialSuccess {
                        rejected_spans: count,
                        error_message: REASON.to_owned(),
                    }),
                }
                .encode_to_vec(),
                "rejectedSpans",
            ),
        };
        let json = if rejected > 0 {
            json!({"partialSuccess": {name: count.to_string(), "errorMessage": REASON}})
        } else {
            json!({})
        };
        self.answer(StatusCode::OK, protobuf, &json)
    }

    pub fn failure(self, status: StatusCode, message: &str) -> Response {
        /// `google.rpc.Status` with the one field that a sender may show.
        #[derive(Clone, PartialEq, Message)]
        struct Status {
            #[prost(string, tag = "2")]
            message: String,
        }
        let protobuf = Status {
            message: message.to_owned(),
        };
        self.answer(
            status,
            protobuf.encode_to_vec(),
            &json!({"message": message}),
        )
    }
}

/// The body without its compression.
pub fn decompress(headers: &HeaderMap, body: Vec<u8>) -> Result<Vec<u8>, Unusable> {
    let encoding = headers
        .get(header::CONTENT_ENCODING)
        .map_or(Some(""), |value| value.to_str().ok())
        .map(|value| value.trim().to_ascii_lowercase());
    match encoding.as_deref() {
        Some("" | "identity") => Ok(body),
        Some("gzip") => {
            let mut plain = Vec::new();
            MultiGzDecoder::new(body.as_slice())
                .take(MAX_BODY as u64 + 1)
                .read_to_end(&mut plain)
                .map_err(|_| Unusable::Unreadable("the body is not gzip"))?;
            if plain.len() > MAX_BODY {
                return Err(Unusable::TooLarge("the decompressed body is too large"));
            }
            Ok(plain)
        }
        _ => Err(Unusable::Unsupported(
            "the content encoding must be gzip or none",
        )),
    }
}

pub fn records(signal: Signal, encoding: Encoding, body: &[u8]) -> Result<Records, Unusable> {
    let mut all = Collected::default();
    match signal {
        Signal::Logs => {
            let request: ExportLogsServiceRequest = decode(encoding, body)?;
            for group in request.resource_logs {
                let resource = resource(group.resource);
                for group in group.scope_logs {
                    let scope = scope(group.scope);
                    for log in group.log_records {
                        all.add(&resource, &scope, log_record(log))?;
                    }
                }
            }
        }
        Signal::Traces => {
            let request: ExportTraceServiceRequest = decode(encoding, body)?;
            for group in request.resource_spans {
                let resource = resource(group.resource);
                for group in group.scope_spans {
                    let scope = scope(group.scope);
                    for span in group.spans {
                        all.add(&resource, &scope, span_record(span))?;
                    }
                }
            }
        }
    }
    Ok(all.records)
}

/// The outline of a request. An empty record takes two bytes to send and
/// hundreds to hold, so the records are counted before any is read.
#[derive(Clone, PartialEq, Message, Deserialize)]
#[serde(default)]
struct Outline {
    #[prost(message, repeated, tag = "1")]
    #[serde(alias = "resourceLogs", alias = "resourceSpans")]
    resources: Vec<OutlineOfResource>,
}

#[derive(Clone, PartialEq, Message, Deserialize)]
#[serde(default)]
struct OutlineOfResource {
    #[prost(message, repeated, tag = "2")]
    #[serde(alias = "scopeLogs", alias = "scopeSpans")]
    scopes: Vec<OutlineOfScope>,
}

#[derive(Clone, PartialEq, Message, Deserialize)]
#[serde(default)]
struct OutlineOfScope {
    #[prost(message, repeated, tag = "2")]
    #[serde(alias = "logRecords", alias = "spans")]
    records: Vec<Unread>,
}

/// Holds nothing, so a list of it takes no memory.
#[derive(Clone, PartialEq, Message, Deserialize)]
struct Unread {}

fn decode<T: Message + Default + DeserializeOwned>(
    encoding: Encoding,
    body: &[u8],
) -> Result<T, Unusable> {
    let outline: Outline = parse(encoding, body)?;
    let scopes = || outline.resources.iter().flat_map(|group| &group.scopes);
    let records: usize = scopes().map(|group| group.records.len()).sum();
    if outline.resources.len().max(scopes().count()).max(records) > MAX_RECORDS {
        return Err(Unusable::TooLarge(
            "the request has more than 10000 records",
        ));
    }
    parse(encoding, body)
}

fn parse<T: Message + Default + DeserializeOwned>(
    encoding: Encoding,
    body: &[u8],
) -> Result<T, Unusable> {
    match encoding {
        Encoding::Protobuf => T::decode(body).ok(),
        Encoding::Json => serde_json::from_slice(body).ok(),
    }
    .ok_or(Unusable::Unreadable("the body is not an OTLP request"))
}

#[derive(Default)]
struct Collected {
    records: Records,
    stored: usize,
}

impl Collected {
    fn add(
        &mut self,
        resource: &Map<String, Value>,
        scope: &Map<String, Value>,
        mut record: Map<String, Value>,
    ) -> Result<(), Unusable> {
        let position = self.records.records.len() + self.records.rejected;
        for (name, group) in [("resource", resource), ("scope", scope)] {
            if !group.is_empty() {
                record.insert(name.to_owned(), Value::Object(group.clone()));
            }
        }
        let record = Value::Object(record).to_string();
        if record.len() > MAX_RECORD_LEN {
            self.records.rejected += 1;
            return Ok(());
        }
        self.stored += record.len();
        if self.stored > MAX_STORED {
            return Err(Unusable::TooLarge(
                "the records with their resources are too large",
            ));
        }
        self.records.records.push((position, record));
        Ok(())
    }
}

fn resource(resource: Option<Resource>) -> Map<String, Value> {
    attributes(resource.unwrap_or_default().attributes)
}

fn scope(scope: Option<InstrumentationScope>) -> Map<String, Value> {
    let scope = scope.unwrap_or_default();
    let mut fields = Fields::default();
    fields.text("name", scope.name);
    fields.text("version", scope.version);
    fields.object("attributes", attributes(scope.attributes));
    fields.0
}

fn log_record(log: LogRecord) -> Map<String, Value> {
    let attributes = attributes(log.attributes);
    let mut fields = Fields::default();
    fields.text("signal", "log".to_owned());
    if let Some(Value::String(id)) = attributes.get(LOG_ID) {
        if !id.trim().is_empty() {
            fields.text("id", format!("log:{id}"));
        }
    }
    // The specification: without the time of the event, the one of its
    // observation.
    fields.time(
        "time",
        if log.time_unix_nano == 0 {
            log.observed_time_unix_nano
        } else {
            log.time_unix_nano
        },
    );
    fields.time("observed_time", log.observed_time_unix_nano);
    if log.severity_number != 0 {
        fields.set("severity_number", json!(log.severity_number));
    }
    fields.text("severity", log.severity_text);
    fields.text("event_name", log.event_name);
    if let Some(body) = log.body {
        fields.set("body", any(body));
    }
    fields.object("attributes", attributes);
    fields.id("trace_id", &log.trace_id);
    fields.id("span_id", &log.span_id);
    fields.0
}

fn span_record(span: Span) -> Map<String, Value> {
    let mut fields = Fields::default();
    fields.text("signal", "span".to_owned());
    if is_id(&span.trace_id) && is_id(&span.span_id) {
        fields.text(
            "id",
            format!("span:{}/{}", hex(&span.trace_id), hex(&span.span_id)),
        );
    }
    fields.id("trace_id", &span.trace_id);
    fields.id("span_id", &span.span_id);
    fields.id("parent_span_id", &span.parent_span_id);
    fields.text("name", span.name);
    let kind = match span::SpanKind::try_from(span.kind) {
        Ok(span::SpanKind::Internal) => "internal",
        Ok(span::SpanKind::Server) => "server",
        Ok(span::SpanKind::Client) => "client",
        Ok(span::SpanKind::Producer) => "producer",
        Ok(span::SpanKind::Consumer) => "consumer",
        Ok(span::SpanKind::Unspecified) | Err(_) => "",
    };
    fields.text("kind", kind.to_owned());
    fields.time("time", span.start_time_unix_nano);
    fields.time("end_time", span.end_time_unix_nano);
    let status = span.status.unwrap_or_default();
    let code = match SpanStatus::try_from(status.code) {
        Ok(SpanStatus::Ok) => "ok",
        Ok(SpanStatus::Error) => "error",
        Ok(SpanStatus::Unset) | Err(_) => "",
    };
    fields.text("status", code.to_owned());
    fields.text("status_message", status.message);
    fields.object("attributes", attributes(span.attributes));
    let events: Vec<_> = span
        .events
        .into_iter()
        .map(|event| {
            let mut fields = Fields::default();
            fields.text("name", event.name);
            fields.time("time", event.time_unix_nano);
            fields.object("attributes", attributes(event.attributes));
            Value::Object(fields.0)
        })
        .collect();
    if !events.is_empty() {
        fields.set("events", Value::Array(events));
    }
    fields.0
}

/// A record names only what the sender gave.
#[derive(Default)]
struct Fields(Map<String, Value>);

impl Fields {
    fn set(&mut self, name: &str, value: Value) {
        self.0.insert(name.to_owned(), value);
    }

    fn text(&mut self, name: &str, value: String) {
        if !value.is_empty() {
            self.set(name, Value::String(value));
        }
    }

    fn object(&mut self, name: &str, value: Map<String, Value>) {
        if !value.is_empty() {
            self.set(name, Value::Object(value));
        }
    }

    fn time(&mut self, name: &str, nanos: u64) {
        if nanos != 0 {
            self.set(name, Value::String(rfc3339(nanos)));
        }
    }

    fn id(&mut self, name: &str, id: &[u8]) {
        if is_id(id) {
            self.set(name, Value::String(hex(id)));
        }
    }
}

/// An id of zeros is no id.
fn is_id(id: &[u8]) -> bool {
    id.iter().any(|byte| *byte != 0)
}

/// Names are unique by the specification. Of a repeated one, the first counts.
fn attributes(list: Vec<KeyValue>) -> Map<String, Value> {
    let mut fields = Map::new();
    for KeyValue { key, value, .. } in list {
        if let Some(value) = value {
            fields.entry(key).or_insert_with(|| any(value));
        }
    }
    fields
}

/// The nesting is limited by both decoders.
fn any(value: AnyValue) -> Value {
    match value.value {
        Some(Any::StringValue(text)) => Value::String(text),
        Some(Any::BoolValue(value)) => Value::Bool(value),
        Some(Any::IntValue(number)) => json!(number),
        // JSON has no NaN and no infinity.
        Some(Any::DoubleValue(number)) if !number.is_finite() => Value::String(number.to_string()),
        Some(Any::DoubleValue(number)) => json!(number),
        Some(Any::ArrayValue(list)) => list.values.into_iter().map(any).collect(),
        Some(Any::KvlistValue(list)) => Value::Object(attributes(list.values)),
        Some(Any::BytesValue(bytes)) => Value::String(hex(&bytes)),
        _ => Value::Null,
    }
}

/// Every `u64` is a time before the year 2555.
fn rfc3339(nanos: u64) -> String {
    let (seconds, nanos) = (nanos / 1_000_000_000, nanos % 1_000_000_000);
    let (days, second) = (seconds / 86_400, seconds % 86_400);
    // Days of the civil calendar in years that start in March:
    // https://howardhinnant.github.io/date_algorithms.html#civil_from_days
    let days = days + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year + era * 400 + u64::from(month <= 2);
    let (hour, minute, second) = (second / 3_600, second / 60 % 60, second % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z")
}

#[cfg(test)]
mod tests {
    use super::rfc3339;

    #[test]
    fn times_are_civil() {
        for (seconds, text) in [
            (0, "1970-01-01T00:00:00"),
            (951_782_399, "2000-02-28T23:59:59"),
            (951_782_400, "2000-02-29T00:00:00"),
            (951_868_800, "2000-03-01T00:00:00"),
            (1_767_225_599, "2025-12-31T23:59:59"),
            (4_107_542_400, "2100-03-01T00:00:00"),
        ] {
            assert_eq!(
                rfc3339(seconds * 1_000_000_000 + 5),
                format!("{text}.000000005Z")
            );
        }
        assert_eq!(rfc3339(u64::MAX), "2554-07-21T23:34:33.709551615Z");
    }
}
