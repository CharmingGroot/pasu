//! What a changed bundle has that the one in use has not, shown once more
//! before it is used.

use std::collections::BTreeSet;

use leptos::prelude::*;

use super::parts::Icon;
use super::setup::{called, file_name, file_order, Draft};
use super::Shared;
use crate::api::{Check, Setup, Touched};
use crate::names;
use crate::web::{Node, Stage};
use crate::yaml::{self, Side};

/// Lines before and after a change.
const AROUND: usize = 2;
/// Lines that one file shows.
const MOST: usize = 400;

#[component]
pub fn Review(
    setup: Memo<Setup>,
    #[prop(into)] draft: Signal<Option<Draft>>,
    #[prop(into)] check: Signal<Option<Check>>,
) -> impl IntoView {
    view! {
        <div class="rw">
            <div class="df">{move || draft.get().map(|draft| files(&draft))}</div>
            <div class="fx">{move || check.get().map(|check| view! { <Effects setup check/> })}</div>
        </div>
    }
}

fn files(draft: &Draft) -> impl IntoView {
    let paths: BTreeSet<_> = draft.stored.keys().chain(draft.files.keys()).collect();
    let mut paths: Vec<_> = paths
        .into_iter()
        .filter(|path| draft.stored.get(*path) != draft.files.get(*path))
        .collect();
    paths.sort_by(|a, b| file_order(a).cmp(&file_order(b)));
    let file = |path: &String| {
        let (before, after) = (draft.stored.get(path), draft.files.get(path));
        let how = match (before, after) {
            (None, _) => "추가",
            (_, None) => "삭제",
            _ => "",
        };
        let text = |text: Option<&String>| text.cloned().unwrap_or_default();
        let (before, after) = (text(before), text(after));
        let parts = yaml::differences(&before, &after, AROUND);
        let all: usize = parts.iter().map(Vec::len).sum();
        let mut left = MOST;
        let parts = parts.into_iter().map(|part| {
            let shown = part.len().min(left);
            left -= shown;
            let line = |line: &yaml::Line| {
                let (class, sign) = match line.side {
                    Side::Both => ("", ""),
                    Side::Before => ("rm", "−"),
                    Side::After => ("nw", "+"),
                };
                let parts = yaml::parts(line.text).into_iter();
                let parts = parts.map(|(part, text)| {
                    view! { <span class=part.class()>{text.to_owned()}</span> }
                });
                view! {
                    <div class=class><i>{line.number}</i><u>{sign}</u>{parts.collect_view()}</div>
                }
            };
            (shown > 0).then(|| {
                view! { <div>{part[..shown].iter().map(line).collect_view()}</div> }
            })
        });
        view! {
            <section>
                <h3>{file_name(path)}<small>{how}</small></h3>
                <div class="ls">{parts.collect_view()}</div>
                {(all > MOST).then(|| view! { <p class="u">{format!("그 외 {}줄", all - MOST)}</p> })}
            </section>
        }
    };
    paths.into_iter().map(file).collect_view()
}

#[component]
fn Effects(setup: Memo<Setup>, check: Check) -> impl IntoView {
    let shared = expect_context::<Shared>();
    let automatic = check.automatic.into_iter().map(|one| {
        let actions: Vec<_> = one.actions.iter().map(|id| shared.action(id).0).collect();
        view! {
            <li><Icon path=names::PLAY/><span>{shared.playbook(&one.name)}<small>{actions.join(", ")}</small></span></li>
        }
    });
    let automatic = automatic.collect::<Vec<_>>();
    let row = |one: &Touched| {
        let stage = match one.part.as_str() {
            "kind" => Stage::Kind,
            "rule" => Stage::Rule,
            _ => Stage::Playbook,
        };
        let node = Node::new(stage, &one.id);
        let (name, icon) = setup.with_untracked(|setup| called(shared, setup, &node));
        let how = match one.how.as_str() {
            "added" => "추가",
            "changed" => "수정",
            "removed" => "삭제",
            _ => "영향",
        };
        let reached = one.how == "reached";
        view! { <li class:u=reached><Icon path=icon/><span>{name}</span><em>{how}</em></li> }
    };
    let part = |id: &str, name: &'static str| {
        let own = check.effects.iter().filter(|one| one.part == id);
        let rows: Vec<_> = own.map(row).collect();
        (!rows.is_empty()).then(|| view! { <h3>{name}</h3><ul>{rows}</ul> })
    };
    view! {
        {(!automatic.is_empty()).then(|| view! { <h3 class="hot">"승인 없이 실행"</h3><ul>{automatic}</ul> })}
        {part("kind", "유형")}{part("rule", "상관분석")}{part("playbook", "대응")}
        {check.effects.is_empty().then(|| view! { <h3>"영향받는 설정"</h3><p class="no">"없음"</p> })}
    }
}
