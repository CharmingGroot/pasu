//! The texts of a bundle on the screen: colors, changed lines and places.

/// What a part of a line is, as its class in the styles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Plain,
    Key,
    Text,
    Comment,
}

impl Part {
    pub fn class(self) -> &'static str {
        match self {
            Self::Plain => "",
            Self::Key => "ky",
            Self::Text => "tx",
            Self::Comment => "cm",
        }
    }
}

/// Splits a line into parts. It is a guess from the line alone: a block of
/// text over several lines has colors as if it were more YAML.
pub fn parts(line: &str) -> Vec<(Part, &str)> {
    let mut found: Vec<(Part, &str)> = Vec::new();
    let bytes = line.as_bytes();
    let (mut at, mut plain) = (0, 0);
    // A word can be a key only at the start, or after one of `{,-` or a space.
    let mut fresh = true;
    while at < bytes.len() {
        let (part, end) = match bytes[at] {
            b'#' if at == 0 || bytes[at - 1] == b' ' => (Part::Comment, bytes.len()),
            quote @ (b'"' | b'\'') if fresh => {
                let end = closing(bytes, at, quote);
                (key_or(bytes, end, Part::Text), end)
            }
            byte if fresh && is_word(byte) => {
                let rest = &bytes[at..];
                let end = at + rest.iter().take_while(|byte| is_word(**byte)).count();
                (key_or(bytes, end, Part::Plain), end)
            }
            byte => {
                fresh = matches!(byte, b' ' | b'{' | b'[' | b',');
                at += 1;
                continue;
            }
        };
        fresh = false;
        if part == Part::Plain {
            at = end;
            continue;
        }
        if plain < at {
            found.push((Part::Plain, &line[plain..at]));
        }
        found.push((part, &line[at..end]));
        (at, plain) = (end, end);
    }
    if plain < line.len() {
        found.push((Part::Plain, &line[plain..]));
    }
    found
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"_-./*".contains(&byte) || !byte.is_ascii()
}

/// Whether what ended at `end` has a colon after it.
fn key_or(bytes: &[u8], end: usize, other: Part) -> Part {
    let is_key =
        bytes.get(end) == Some(&b':') && bytes.get(end + 1).is_none_or(|byte| *byte == b' ');
    if is_key {
        Part::Key
    } else {
        other
    }
}

/// The end of a quoted text, or of the line.
fn closing(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut at = start + 1;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' if quote == b'"' => at += 1,
            byte if byte == quote => return at + 1,
            _ => {}
        }
        at += 1;
    }
    bytes.len()
}

/// More lines than this between the first and the last change all count as
/// changed.
const COMPARED: usize = 600;

/// The lines of `after` that are not in `before`, by their index.
pub fn changed(before: &str, after: &str) -> Vec<bool> {
    let (old, new): (Vec<_>, Vec<_>) = (before.split('\n').collect(), after.split('\n').collect());
    let pairs = old.iter().zip(&new);
    let start = pairs.take_while(|(old, new)| old == new).count();
    let pairs = old[start..].iter().rev().zip(new[start..].iter().rev());
    let end = pairs.take_while(|(old, new)| old == new).count();
    let (old, middle) = (&old[start..old.len() - end], &new[start..new.len() - end]);
    let mut marks = vec![false; new.len()];
    let marked = &mut marks[start..start + middle.len()];
    if old.len().max(middle.len()) > COMPARED {
        marked.fill(true);
        return marks;
    }
    // The length of the longest common rest from each pair of lines on.
    let width = middle.len() + 1;
    let mut common = vec![0_u16; (old.len() + 1) * width];
    for (i, one) in old.iter().enumerate().rev() {
        for (j, other) in middle.iter().enumerate().rev() {
            common[i * width + j] = if one == other {
                common[(i + 1) * width + j + 1] + 1
            } else {
                common[(i + 1) * width + j].max(common[i * width + j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    while j < middle.len() {
        if i == old.len() {
            marked[j] = true;
            j += 1;
        } else if old[i] == middle[j] {
            (i, j) = (i + 1, j + 1);
        } else if common[(i + 1) * width + j] >= common[i * width + j + 1] {
            i += 1;
        } else {
            marked[j] = true;
            j += 1;
        }
    }
    marks
}

/// The first line that gives `key` this value, counted from 1.
pub fn line_of(text: &str, key: &str, value: &str) -> Option<usize> {
    let start = format!("{key}: {value}");
    let has = |line: &str| {
        line.match_indices(&start).any(|(at, _)| {
            let before = line[..at].bytes().next_back();
            let after = line[at + start.len()..].bytes().next();
            before.is_none_or(|byte| b" {,-".contains(&byte))
                && after.is_none_or(|byte| b" ,}".contains(&byte))
        })
    };
    text.lines().position(has).map(|at| at + 1)
}

/// The spaces that a new line after this one starts with.
pub fn indent(line: &str) -> String {
    let spaces = line.len() - line.trim_start_matches(' ').len();
    let more = if line.trim_end().ends_with(':') { 2 } else { 0 };
    " ".repeat(spaces + more)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_has_keys_texts_and_a_comment() {
        use Part::{Comment, Key, Plain, Text};
        let line = "  - {name: 외부 경고, 'a b': \"x # y\"} # why";
        assert_eq!(
            parts(line),
            [
                (Plain, "  - {"),
                (Key, "name"),
                (Plain, ": 외부 경고, "),
                (Key, "'a b'"),
                (Plain, ": "),
                (Text, "\"x # y\""),
                (Plain, "} "),
                (Comment, "# why"),
            ]
        );
        assert_eq!(
            parts("event_id: /id"),
            [(Key, "event_id"), (Plain, ": /id")]
        );
        assert_eq!(
            parts("url: http://a"),
            [(Key, "url"), (Plain, ": http://a")]
        );
        assert_eq!(parts("'open"), [(Text, "'open")]);
        assert_eq!(parts(""), []);
        for line in [line, "a: 'it''s' b", "가: \"\\\"나\" #", "- 가나: 다#라"] {
            let text: String = parts(line).into_iter().map(|(_, text)| text).collect();
            assert_eq!(text, line);
        }
    }

    #[test]
    fn only_lines_that_are_new_or_different_are_marked() {
        assert_eq!(changed("a\nb\nc", "a\nb\nc"), [false; 3]);
        assert_eq!(
            changed("a\nb\nc", "a\nx\nb\ny\nc"),
            [false, true, false, true, false]
        );
        assert_eq!(changed("a\nb\nc", "a\nc"), [false, false]);
        assert_eq!(changed("", "a\nb"), [true, true]);
        assert_eq!(changed("a\na", "a\na\na"), [false, false, true]);
    }

    #[test]
    fn a_value_is_found_as_a_whole() {
        let text = "x: 1\n- {kind: scan_more}\n- {rule: a, kind: scan, b: c}\nkind: scan";
        assert_eq!(line_of(text, "kind", "scan"), Some(3));
        assert_eq!(line_of(text, "kind", "sca"), None);
        assert_eq!(line_of("  - id: one\n", "id", "one"), Some(1));
        assert_eq!(line_of("unkind: scan", "kind", "scan"), None);
    }

    #[test]
    fn a_new_line_goes_on_where_the_last_one_began() {
        assert_eq!(indent("  - a: b"), "  ");
        assert_eq!(indent("  rules:"), "    ");
        assert_eq!(indent(""), "");
    }
}
