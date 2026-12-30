//! Read tool executions from OpenTelemetry GenAI spans.
//!
//! Agent frameworks report each tool they run as an `execute_tool` span. This
//! module turns those spans, in OTLP/JSON, into tool request observations. It
//! follows one release of the conventions, [`SEMCONV_VERSION`], and every
//! attribute name it knows is in this file.
//!
//! The spans come from the application. They name no host, cgroup or process,
//! and the run they claim is a claim. Arguments and results are never read,
//! even when the application chose to export them.

use pasu_events::{Clock, Event, Kind, Quality, Reference, Target, Time, VERSION};

/// The release of `open-telemetry/semantic-conventions-genai` this module reads.
pub const SEMCONV_VERSION: &str = "0.1.0";
pub use pasu_events::TOOL_CALL;
/// The resource attribute an application sets to claim a run. `pasu run`
/// exports it to the command through `OTEL_RESOURCE_ATTRIBUTES`.
pub const RUN_ATTRIBUTE: &str = "pasu.run.id";

const OPERATION: &str = "gen_ai.operation.name";
const EXECUTE_TOOL: &str = "execute_tool";
const TOOL_NAME: &str = "gen_ai.tool.name";
const TOOL_CALL_ID: &str = "gen_ai.tool.call.id";

/// The export could not be read at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

impl std::fmt::Display for Malformed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not an OTLP/JSON trace export")
    }
}

impl std::error::Error for Malformed {}

/// What one export contained.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ToolRequests {
    /// One observation per tool execution, in export order.
    pub events: Vec<Event>,
    /// Spans that are not tool executions.
    pub other_spans: usize,
    /// Tool execution spans that could not be used: no tool name, no valid
    /// identifiers or times, or a value the event contract refuses.
    pub rejected: usize,
    /// Parts that are not what a trace export holds in their place: an entry
    /// of `resourceSpans`, of `scopeSpans` or of `spans` that is not an
    /// object, and a `scopeSpans` or `spans` that is not an array. What such
    /// a part held was not read. A part left out is not counted: it is the
    /// way an export says it holds nothing there.
    pub malformed: usize,
}

/// Convert one OTLP/JSON trace export (`resourceSpans`) to tool requests.
///
/// `source` is the namespace the adapter assigns to this application stream.
///
/// # Errors
/// When `export` is not JSON or has no `resourceSpans` array. A span that
/// cannot be used is counted in [`ToolRequests::rejected`] instead, and a
/// part below `resourceSpans` of the wrong shape in
/// [`ToolRequests::malformed`].
pub fn tool_requests(
    export: &str,
    source: &str,
    collected: Time,
) -> Result<ToolRequests, Malformed> {
    let root: serde_json::Value = serde_json::from_str(export).map_err(|_| Malformed)?;
    let resources = root
        .get("resourceSpans")
        .and_then(|v| v.as_array())
        .ok_or(Malformed)?;
    let mut out = ToolRequests::default();
    for resource in resources {
        if !resource.is_object() {
            out.malformed += 1;
            continue;
        }
        let run = attribute(resource.pointer("/resource/attributes"), RUN_ATTRIBUTE);
        for scope in list(resource.get("scopeSpans"), &mut out.malformed) {
            if !scope.is_object() {
                out.malformed += 1;
                continue;
            }
            for span in list(scope.get("spans"), &mut out.malformed) {
                if !span.is_object() {
                    out.malformed += 1;
                    continue;
                }
                let attributes = span.get("attributes");
                if attribute(attributes, OPERATION) != Some(EXECUTE_TOOL) {
                    out.other_spans += 1;
                    continue;
                }
                match tool_request(span, attributes, run, source, collected) {
                    Some(event) => out.events.push(event),
                    None => out.rejected += 1,
                }
            }
        }
    }
    Ok(out)
}

/// The entries of a repeated field. Left out, it has none. Present and not
/// an array, it is counted and has none that can be read.
fn list<'a>(
    field: Option<&'a serde_json::Value>,
    malformed: &mut usize,
) -> &'a [serde_json::Value] {
    match field {
        None => &[],
        Some(serde_json::Value::Array(entries)) => entries,
        Some(_) => {
            *malformed += 1;
            &[]
        }
    }
}

fn tool_request(
    span: &serde_json::Value,
    attributes: Option<&serde_json::Value>,
    run: Option<&str>,
    source: &str,
    collected: Time,
) -> Option<Event> {
    let trace = hex_id(span.get("traceId")?, 32)?;
    let id = hex_id(span.get("spanId")?, 16)?;
    let start = nanos(span.get("startTimeUnixNano")?)?;
    // A span still open, or one whose end precedes its start, has no known
    // duration: record the instant it began.
    let duration = span
        .get("endTimeUnixNano")
        .and_then(nanos)
        .and_then(|end| end.checked_sub(start))
        .filter(|d| *d != 0)
        .unwrap_or(1);
    let event = Event {
        version: VERSION,
        source: source.to_string(),
        id: format!("{trace}:{id}"),
        evidence: format!("otel:{trace}/{id}"),
        occurred: Time {
            clock: Clock::Unix,
            ns: start,
            precision_ns: duration,
        },
        collected,
        quality: Quality::Observed,
        kind: Kind::ToolRequest,
        scope: None,
        process: None,
        claimed_run: run.map(str::to_string),
        verdict: None,
        parent: None,
        target: Some(Target::Tool(attribute(attributes, TOOL_NAME)?.to_string())),
        cause: attribute(attributes, TOOL_CALL_ID).map(|call| Reference {
            source: TOOL_CALL.to_string(),
            id: call.to_string(),
        }),
        approval: None,
        evidence_quality: None,
        view: None,
        authorization: None,
        revokes: None,
    };
    event.validate().ok().map(|()| event)
}

/// The string value of `key` in an OTLP attribute list.
fn attribute<'a>(attributes: Option<&'a serde_json::Value>, key: &str) -> Option<&'a str> {
    attributes?
        .as_array()?
        .iter()
        .find(|entry| entry.get("key").and_then(|k| k.as_str()) == Some(key))?
        .pointer("/value/stringValue")?
        .as_str()
}

/// A trace or span identifier: lowercase hex of the expected length, not zero.
fn hex_id(value: &serde_json::Value, len: usize) -> Option<String> {
    let text = value.as_str()?;
    let valid = text.len() == len
        && text.bytes().all(|b| b.is_ascii_hexdigit())
        && text.bytes().any(|b| b != b'0');
    valid.then(|| text.to_ascii_lowercase())
}

/// OTLP/JSON writes 64-bit integers as strings. Some exporters write numbers.
fn nanos(value: &serde_json::Value) -> Option<u64> {
    match value {
        serde_json::Value::String(text) => text.parse().ok(),
        other => other.as_u64(),
    }
}
