//! The synthetic policies of `SPEC/scope-controls` are policies this crate
//! reads, so the scopes written out for them describe the real syntax.

use pasu_rules::{Action, Ruleset};
use std::path::PathBuf;

fn policy(name: &str) -> (String, Ruleset) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../SPEC/scope-controls/policies")
        .join(name);
    let text = std::fs::read_to_string(&path).unwrap();
    let rules = Ruleset::from_yaml(&text).unwrap();
    (text, rules)
}

#[test]
fn every_synthetic_policy_loads_with_the_rules_it_states() {
    for name in [
        "tool-v1.yaml",
        "tool-v2.yaml",
        "host-v1.yaml",
        "host-v2.yaml",
        "same-name.yaml",
    ] {
        let (text, rules) = policy(name);
        assert_eq!(rules.rules.len(), text.matches("- name:").count(), "{name}");
        for rule in &rules.rules {
            // Today's syntax states a tool or a host, and nothing else.
            assert!(
                rule.matcher.tool.is_some() != rule.matcher.host.is_some(),
                "{name}"
            );
        }
    }
    assert!(matches!(policy("tool-v1.yaml").1.default, Action::Deny));
    assert!(matches!(policy("host-v2.yaml").1.default, Action::Allow));
}

/// Two rules of one name load side by side, so a name does not say which
/// rule judged: the scope record names a rule by its place.
#[test]
fn rules_of_one_name_load_side_by_side() {
    let (_, rules) = policy("same-name.yaml");
    let named: Vec<_> = rules
        .rules
        .iter()
        .filter(|rule| rule.name == "allow-llm")
        .collect();
    assert_eq!(named.len(), 2);
    assert!(matches!(named[0].action, Action::Allow));
    assert!(matches!(named[1].action, Action::Deny));
}

/// A user's rules are put before the project's and the stricter default is
/// kept, so one file's digest does not name the policy in force.
#[test]
fn a_layered_policy_is_more_than_one_file() {
    let project = policy("host-v2.yaml").1;
    let user = policy("tool-v1.yaml").1;
    let merged = project.layered(user);
    assert_eq!(merged.rules.len(), 3);
    assert_eq!(merged.rules[0].name, "allow-read");
    assert_eq!(merged.rules[2].name, "allow-llm");
    assert!(matches!(merged.default, Action::Deny));
}
