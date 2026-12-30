//! This scanner as a [`pasu_core::Inspector`].
//!
//! The only module that knows a pasu crate. It is behind the `inspector`
//! feature, which is off by default, so a gateway that has never heard of pasu
//! still builds the scanner without one.

use pasu_core::{Finding, Inspector};

use crate::Filter;

/// Korean PII, as a pasu inspector.
///
/// ```
/// use pasu_core::Inspector;
/// use pasu_pii_kr::PiiKr;
///
/// let found = PiiKr::builtin().inspect("테스트 카드 4242-4242-4242-4242");
/// assert_eq!(found[0].rule, "card");
/// ```
pub struct PiiKr {
    filter: Filter,
}

impl PiiKr {
    /// The rules shipped with the scanner.
    #[must_use]
    pub fn builtin() -> Self {
        Self {
            filter: Filter::builtin(),
        }
    }

    /// A scanner an operator configured themselves.
    #[must_use]
    pub fn with_filter(filter: Filter) -> Self {
        Self { filter }
    }
}

impl Inspector for PiiKr {
    fn name(&self) -> &str {
        "pii-kr"
    }

    fn inspect(&self, text: &str) -> Vec<Finding> {
        // Every hit, not the first. Refusing needs only one, but redacting needs
        // all of them — masking one occurrence and sending the rest is not
        // masking. `check_all` keeps the same allow-wins priority as `check`, so
        // the two never disagree about a piece of text.
        self.filter
            .check_all(text)
            .into_iter()
            .map(|hit| Finding {
                inspector: "pii-kr".into(),
                rule: hit.rule,
                span: hit.span,
            })
            .collect()
    }
}

#[cfg(all(test, feature = "ko"))]
mod tests {
    use super::*;

    #[test]
    fn a_hit_becomes_a_finding_that_names_the_rule_and_not_the_value() {
        let found = PiiKr::builtin().inspect("고객 주민번호는 900101-1234567 입니다");

        let finding = found.first().expect("a hit");
        assert_eq!(finding.rule, "ko-rrn");
        assert_eq!(finding.inspector, "pii-kr");
        assert!(!finding.span.is_empty());
    }

    /// The adapter must not narrow what the scanner reports: a redactor reading
    /// findings needs every occurrence, not the first.
    #[test]
    fn every_occurrence_becomes_a_finding() {
        let text = "첫 번째 900101-1234567, 두 번째 900101-1234567 입니다";

        let found = PiiKr::builtin().inspect(text);

        assert_eq!(found.len(), 2, "{found:?}");
    }

    #[test]
    fn ordinary_text_finds_nothing() {
        assert!(PiiKr::builtin().inspect("오늘 날씨 어때?").is_empty());
    }
}
