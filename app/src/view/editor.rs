//! The text of one file. The field for the text lies over the same text in
//! colors, so both must have the same letters in the same places.

use leptos::ev;
use leptos::html::{Div, Textarea};
use leptos::prelude::*;
use wasm_bindgen::JsCast;

use super::setup::Spot;
use super::Shared;
use crate::yaml::{self, Part};

/// As in the styles.
const LINE_HEIGHT: i32 = 20;
/// A longer text has no colors.
const COLORED: usize = 4000;

#[component]
pub fn Editor() -> impl IntoView {
    let shared = expect_context::<Shared>();
    let settings = shared.settings;
    let field = NodeRef::<Textarea>::new();
    let frame = NodeRef::<Div>::new();
    let file = Memo::new(move |_| {
        let place = settings.place.get()?;
        Some((place.connector, place.file))
    });
    // The text as the server has it, and as it is here.
    let texts = Memo::new(move |_| {
        let (connector, file) = file.get()?;
        settings.drafts.with(|drafts| {
            let draft = drafts.get(&connector)?;
            let stored = draft.stored.get(&file).cloned().unwrap_or_default();
            Some((stored, draft.files.get(&file)?.clone()))
        })
    });
    // What is typed is left alone, as a syllable can be unfinished.
    Effect::new(move |_| {
        texts.with(|texts| {
            let text = texts.as_ref().map_or("", |(_, text)| text);
            if let Some(field) = field.get().filter(|field| field.value() != *text) {
                field.set_value(text);
            }
        });
    });
    let marked = RwSignal::new(None::<usize>);
    let loaded = Memo::new(move |_| texts.with(Option::is_some));
    Effect::new(move |_| {
        let spot = settings.place.get().map(|place| place.spot);
        if !loaded.get() {
            return;
        }
        let line = texts.with_untracked(|texts| {
            let (_, text) = texts.as_ref()?;
            match spot? {
                Spot::Top => None,
                Spot::Line(line) => Some(line),
                Spot::Value(key, value) => yaml::line_of(text, key, &value),
            }
        });
        marked.set(line);
        if let Some(frame) = frame.get() {
            // The lines are there after this turn.
            request_animation_frame(move || {
                let line = i32::try_from(line.unwrap_or(1)).unwrap_or(1);
                frame.set_scroll_top((line - 4) * LINE_HEIGHT);
                frame.set_scroll_left(0);
            });
        }
    });
    let faults = Memo::new(move |_| {
        let Some((connector, file)) = file.get() else {
            return Vec::new();
        };
        shared.checked.with(|checked| {
            let same = checked.as_ref().filter(|one| {
                settings.drafts.with(|drafts| {
                    drafts
                        .get(&connector)
                        .is_some_and(|draft| draft.files == one.files)
                })
            });
            let problems = same.into_iter().flat_map(|one| &one.check.problems);
            let here = problems.filter(|fault| fault.file.as_ref() == Some(&file));
            here.filter_map(|fault| fault.line).collect::<Vec<_>>()
        })
    });
    let lines = move || {
        texts.with(|texts| {
            let (stored, text) = texts.as_ref()?;
            let changed = yaml::changed(stored, text);
            let plain = changed.len() > COLORED;
            let line = |(at, line): (usize, &str)| {
                let parts = if plain {
                    vec![(Part::Plain, line)]
                } else {
                    yaml::parts(line)
                };
                let parts = parts.into_iter().map(|(part, text)| {
                    view! { <span class=part.class()>{text.to_owned()}</span> }
                });
                view! {
                    <div class:nw=changed[at] class:at=move || marked.get() == Some(at + 1)
                        class:er=move || faults.with(|faults| faults.contains(&(at + 1)))>
                        <i>{at + 1}</i>{parts.collect_view()}
                    </div>
                }
            };
            Some(text.split('\n').enumerate().map(line).collect_view())
        })
    };
    let typed = move |_| {
        let Some(text) = field.get_untracked().map(|field| field.value()) else {
            return;
        };
        marked.set(None);
        if let Some((_, file)) = file.get_untracked() {
            settings.edit(|files| {
                files.insert(file, text);
            });
        }
    };
    let pressed = move |event: ev::KeyboardEvent| {
        let held = event.meta_key() || event.ctrl_key() || event.alt_key() || event.shift_key();
        let Some(field) = field
            .get_untracked()
            .filter(|_| !held && !event.is_composing())
        else {
            return;
        };
        match event.key().as_str() {
            "Tab" => insert("  "),
            "Enter" => {
                let start = field.selection_start().ok().flatten().unwrap_or(0);
                let before: Vec<_> = field.value().encode_utf16().take(start as usize).collect();
                let before = String::from_utf16_lossy(&before);
                let line = before.rsplit('\n').next().unwrap_or_default();
                insert(&format!("\n{}", yaml::indent(line)));
            }
            "Escape" => {
                event.stop_propagation();
                let _ = field.blur();
                return;
            }
            _ => return,
        }
        event.prevent_default();
    };
    view! {
        <div class="code" node_ref=frame>
            <div class="sheet" class:gone=move || !loaded.get()>
                <div aria-hidden="true">{lines}</div>
                <textarea node_ref=field spellcheck="false" autocomplete="off" autocapitalize="off" wrap="off"
                    aria-label=move || file.get().map(|(_, file)| file) on:input=typed on:keydown=pressed></textarea>
            </div>
        </div>
    }
}

/// Writes at the cursor as if it were typed, so that it can be undone.
fn insert(text: &str) {
    if let Ok(document) = document().dyn_into::<web_sys::HtmlDocument>() {
        let _ = document.exec_command_with_show_ui_and_value("insertText", false, text);
    }
}
