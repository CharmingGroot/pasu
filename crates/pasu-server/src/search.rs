//! What a person looks for in a list. Every word must be found, in a value or
//! in a name that the screen shows for it.

use std::collections::BTreeMap;

use crate::names::{Label, Names};

const MAX_WORDS: usize = 8;
const MAX_LENGTH: usize = 200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Search(pub(crate) Vec<Word>);

/// A part of a value, or one of the things whose name has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Word {
    pub text: String,
    pub connectors: Vec<String>,
    pub kinds: Vec<String>,
    pub rules: Vec<String>,
}

impl Search {
    /// `None` for a text without a word.
    pub fn new(
        text: &str,
        names: &Names,
        connectors: &[&str],
    ) -> Result<Option<Self>, &'static str> {
        let words: Vec<_> = text.split_whitespace().collect();
        if words.len() > MAX_WORDS || text.chars().count() > MAX_LENGTH {
            return Err("a search has up to 8 words and 200 characters");
        }
        let words: Vec<_> = words
            .into_iter()
            .map(|text| {
                let wanted = text.to_lowercase();
                let named = |labels: &BTreeMap<String, Label>| {
                    let labels = labels.iter();
                    labels
                        .filter(|(_, label)| label.name.to_lowercase().contains(&wanted))
                        .map(|(id, _)| id.clone())
                        .collect::<Vec<_>>()
                };
                // An event has its connector only by id, so these are all here.
                let mut from = named(&names.connectors);
                let ids = connectors.iter().filter(|id| id.contains(&wanted));
                from.extend(ids.map(|id| (*id).to_owned()));
                Word {
                    text: text.to_owned(),
                    connectors: from,
                    kinds: named(&names.kinds),
                    rules: named(&names.rules),
                }
            })
            .collect();
        Ok((!words.is_empty()).then_some(Self(words)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_stands_for_what_is_called_so() {
        let label = |name: &str| Label {
            name: name.to_owned(),
            icon: None,
        };
        let names = Names {
            connectors: BTreeMap::from([("fw".to_owned(), label("Office Wall"))]),
            kinds: BTreeMap::from([
                ("login".to_owned(), label("로그인 성공")),
                ("login_failed".to_owned(), label("로그인 실패")),
            ]),
            rules: BTreeMap::new(),
        };
        let search = |text: &str| Search::new(text, &names, &["fw", "box"]);
        assert_eq!(search("  "), Ok(None));
        let Search(words) = search(" 로그인  wall Box ").unwrap().unwrap();
        assert_eq!(words[0].kinds, ["login", "login_failed"]);
        assert_eq!(words[1].connectors, ["fw"]);
        assert_eq!(
            (words[2].text.as_str(), &words[2].connectors[..]),
            ("Box", &["box".to_owned()][..])
        );
        assert!(search("a b c d e f g h i").is_err());
        assert!(search(&"a".repeat(201)).is_err());
    }
}
