//! Finds events and incidents by a part of what they have.

use super::{Bars, Error, Flow, Statement, Store};
use crate::asset::Called;
use crate::event::Severity;
use crate::search::Search;

/// How far back from the newest event a search goes. It reads every event on
/// its way, and nothing is stored meanwhile.
pub(super) const REACH: i64 = 200_000;

/// The condition on a row of `event` for one of several severities.
pub(super) const OF_SEVERITY: &str =
    "json_extract(event.body,'$.severity') IN (SELECT value FROM json_each(?6)) AND ";

/// Gives [`OF_SEVERITY`] its value. Without severities, it is not there.
pub(super) fn bind_severity(rows: &mut Statement<'_>, any: &[Severity]) -> Result<(), Error> {
    if !any.is_empty() {
        rows.bind((6, serde_json::to_string(any)?.as_str()))?;
    }
    Ok(())
}

/// The most names and addresses of an asset that events are searched for.
const MAX_CALLED: usize = 60;
/// Where the values of [`about_condition`] begin: behind those of every word.
const ABOUT: usize = 60;

/// The condition on a row of `event` that is about an asset. Names are compared
/// as [`crate::asset::key`] does.
pub(super) fn about_condition(called: &Called) -> String {
    let texts = texts(called).count();
    if texts == 0 {
        return "0 AND ".to_owned();
    }
    // The text of the event is looked at first: taking it apart is slow.
    let found: Vec<_> = (0..texts)
        .map(|at| format!("event.body LIKE ?{} ESCAPE '\\'", ABOUT + 3 + at))
        .collect();
    format!(
        "({}) AND EXISTS(SELECT 1 FROM json_each(event.body,'$.subject') WHERE {}) AND ",
        found.join(" OR "),
        is_called("key")
    )
}

/// The same for a row of `incident`: one of its events is about the asset.
pub(super) fn incident_about_condition() -> String {
    // The fields by which an asset has its incidents.
    format!(
        "EXISTS(SELECT 1 FROM incident_part AS part WHERE part.incident=incident.number
             AND field IN ('host','user','src_ip','dst_ip') AND ({})) AND ",
        is_called("field")
    )
}

/// The condition on a field and its `value` that are what an asset is called.
fn is_called(key: &str) -> String {
    let [field, names, ips] = [ABOUT, ABOUT + 1, ABOUT + 2];
    format!(
        "{key}=?{field} AND (lower(value) IN (SELECT value FROM json_each(?{names}))
             OR {key}='host' AND instr(value,'.')>1
                 AND lower(substr(value,1,instr(value,'.')-1))
                     IN (SELECT value FROM json_each(?{names})))
         OR {key} NOT IN ('host','user','agent')
             AND value IN (SELECT value FROM json_each(?{ips}))"
    )
}

fn texts(called: &Called) -> impl Iterator<Item = &String> {
    called.names.iter().chain(&called.ips).take(MAX_CALLED)
}

/// Gives [`about_condition`] its values.
pub(super) fn bind_about(rows: &mut Statement<'_>, called: &Called) -> Result<(), Error> {
    if texts(called).next().is_none() {
        return Ok(());
    }
    bind_called(rows, called)?;
    for (at, text) in texts(called).enumerate() {
        rows.bind((ABOUT + 3 + at, pattern(&quoted(text)?).as_str()))?;
    }
    Ok(())
}

/// Gives [`incident_about_condition`] its values.
pub(super) fn bind_called(rows: &mut Statement<'_>, called: &Called) -> Result<(), Error> {
    rows.bind((ABOUT, called.field))?;
    rows.bind((ABOUT + 1, serde_json::to_string(&called.names)?.as_str()))?;
    rows.bind((ABOUT + 2, serde_json::to_string(&called.ips)?.as_str()))?;
    Ok(())
}

/// A text as JSON has it, without the quotes around it.
fn quoted(text: &str) -> Result<String, Error> {
    let quoted = serde_json::to_string(text)?;
    Ok(quoted[1..quoted.len() - 1].to_owned())
}

/// The condition on a row of `event` that every word asks for.
pub(super) fn event_condition(search: &Search) -> String {
    let words = 0..search.0.len();
    words.map(|at| format!("{} AND ", event_word(at))).collect()
}

/// The text of the event is looked at first: taking it apart is slow.
fn event_word(at: usize) -> String {
    let [text, quoted, kinds, connectors, _] = places(at);
    format!(
        "(event.kind IN (SELECT value FROM json_each(?{kinds})) OR event.kind LIKE ?{text} ESCAPE '\\'
          OR ?{connectors}<>'[]' AND EXISTS(SELECT 1 FROM raw WHERE raw.seq=event.seq
              AND raw.connector IN (SELECT value FROM json_each(?{connectors})))
          OR event.body LIKE ?{quoted} ESCAPE '\\' AND (
              EXISTS(SELECT 1 FROM json_each(event.body,'$.subject') WHERE value LIKE ?{text} ESCAPE '\\')
              OR EXISTS(SELECT 1 FROM json_each(event.body,'$.values') WHERE value LIKE ?{text} ESCAPE '\\')))"
    )
}

/// The same for a row of `incident`: its entity, a rule or an event has it.
pub(super) fn incident_condition(search: &Search) -> String {
    let words = 0..search.0.len();
    words
        .map(|at| {
            let event = event_word(at);
            let [text, _, _, _, rules] = places(at);
            format!(
                "(incident.entity LIKE ?{text} ESCAPE '\\'
                  OR EXISTS(SELECT 1 FROM incident_finding AS part
                      JOIN finding ON finding.number=part.finding
                      WHERE part.incident=incident.number AND (
                          finding.rule IN (SELECT value FROM json_each(?{rules}))
                          OR finding.rule LIKE ?{text} ESCAPE '\\'))
                  OR EXISTS(SELECT 1 FROM incident_event AS part
                      JOIN event ON event.seq=part.event
                      WHERE part.incident=incident.number AND {event})) AND "
            )
        })
        .collect()
}

/// The numbers of the values that a word has in a statement: its text, the same
/// as JSON has it, kinds, connectors and rules. Those before are of the caller.
fn places(at: usize) -> [usize; 5] {
    let first = 10 + 5 * at;
    [first, first + 1, first + 2, first + 3, first + 4]
}

/// Gives the conditions their values. Only those of incidents have rules.
pub(super) fn bind(rows: &mut Statement<'_>, search: &Search, rules: bool) -> Result<(), Error> {
    for (at, word) in search.0.iter().enumerate() {
        let values = [
            pattern(&word.text),
            pattern(&quoted(&word.text)?),
            serde_json::to_string(&word.kinds)?,
            serde_json::to_string(&word.connectors)?,
            serde_json::to_string(&word.rules)?,
        ];
        let used = if rules { 5 } else { 4 };
        for (place, value) in places(at).into_iter().zip(values).take(used) {
            rows.bind((place, value.as_str()))?;
        }
    }
    Ok(())
}

/// A pattern for a text that has `text` anywhere.
fn pattern(text: &str) -> String {
    let mut pattern = String::from("%");
    for c in text.chars() {
        if matches!(c, '%' | '_' | '\\') {
            pattern.push('\\');
        }
        pattern.push(c);
    }
    pattern.push('%');
    pattern
}

impl Store {
    /// The events of a period with these words, one of these severities and
    /// about this asset, by connector and kind.
    pub fn flows(
        &self,
        bars: Bars,
        search: Option<&Search>,
        severity: &[Severity],
        about: Option<&Called>,
    ) -> Result<Vec<Flow>, Error> {
        let mut found = search.map(event_condition).unwrap_or_default();
        if !severity.is_empty() {
            found += OF_SEVERITY;
        }
        found.extend(about.map(about_condition));
        let mut rows = self.db.prepare(format!(
            "SELECT connector,coalesce(event.kind,'') AS kind,(occurred_at-?1)/?2 AS part,count(*)
             FROM event JOIN raw ON raw.seq=event.seq
             WHERE {found} occurred_at>=?1
             AND event.seq>(SELECT max(seq) FROM event)-{REACH}
             GROUP BY connector,2,part ORDER BY connector,2"
        ))?;
        rows.bind((1, bars.since))?;
        rows.bind((2, bars.width))?;
        bind_severity(&mut rows, severity)?;
        if let Some(search) = search {
            bind(&mut rows, search, false)?;
        }
        if let Some(about) = about {
            bind_about(&mut rows, about)?;
        }
        let mut flows = Vec::new();
        while rows.next()? == sqlite::State::Row {
            bars.add(
                &mut flows,
                (rows.read(0)?, rows.read(1)?),
                rows.read(2)?,
                rows.read(3)?,
            );
        }
        Ok(flows)
    }
}
