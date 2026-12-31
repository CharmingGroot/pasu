//! The menu bar of macOS. It names the shortcuts, so the screens do not.

use tauri::menu::{AboutMetadata, Menu, MenuItem, PredefinedMenuItem as Known, Submenu};
use tauri::{AppHandle, Manager, Wry};

/// What the page does itself: the word it is sent, the name and the keys.
const PAGES: [(&str, &str, &str); 5] = [
    ("status", "현황", "Cmd+1"),
    ("incidents", "인시던트", "Cmd+2"),
    ("assets", "자산", "Cmd+3"),
    ("events", "이벤트", "Cmd+4"),
    ("setup", "관리", "Cmd+5"),
];
// Shift and Cmd with a digit takes a picture of the display.
const PERIODS: [(&str, &str, &str); 3] = [
    ("hour", "1시간", "Alt+Cmd+1"),
    ("day", "24시간", "Alt+Cmd+2"),
    ("week", "7일", "Alt+Cmd+3"),
];
const OTHER: [(&str, &str, &str); 2] =
    [("back", "뒤로", "Cmd+["), ("refresh", "새로 고침", "Cmd+R")];
const FIND: [(&str, &str, &str); 2] =
    [("find", "찾기", "Cmd+F"), ("filter", "필터", "Shift+Cmd+F")];

pub fn new(app: &AppHandle) -> tauri::Result<Menu<Wry>> {
    let name = app.package_info().name.clone();
    let about = AboutMetadata {
        name: Some(name.clone()),
        version: Some(app.package_info().version.to_string()),
        ..Default::default()
    };
    let line = || Known::separator(app);
    let view = Submenu::new(app, "보기", true)?;
    for group in [&PAGES[..], &PERIODS, &OTHER] {
        for (id, name, keys) in group {
            view.append(&MenuItem::with_id(app, *id, name, true, Some(keys))?)?;
        }
        view.append(&line()?)?;
    }
    view.append(&Known::fullscreen(app, Some("전체 화면"))?)?;
    Menu::with_items(
        app,
        &[
            &Submenu::with_items(
                app,
                &name,
                true,
                &[
                    &Known::about(app, Some(&format!("{name} 정보")), Some(about))?,
                    &line()?,
                    &Known::hide(app, Some(&format!("{name} 가리기")))?,
                    &Known::hide_others(app, Some("기타 가리기"))?,
                    &line()?,
                    &Known::quit(app, Some(&format!("{name} 종료")))?,
                ],
            )?,
            // Without these, the keys do not work in the fields of the page.
            &Submenu::with_items(
                app,
                "편집",
                true,
                &[
                    &Known::undo(app, Some("실행 취소"))?,
                    &Known::redo(app, Some("실행 복귀"))?,
                    &line()?,
                    &Known::cut(app, Some("오려두기"))?,
                    &Known::copy(app, Some("복사하기"))?,
                    &Known::paste(app, Some("붙여넣기"))?,
                    &Known::select_all(app, Some("전체 선택"))?,
                    &line()?,
                    &MenuItem::with_id(app, FIND[0].0, FIND[0].1, true, Some(FIND[0].2))?,
                    &MenuItem::with_id(app, FIND[1].0, FIND[1].1, true, Some(FIND[1].2))?,
                ],
            )?,
            &view,
            &Submenu::with_items(
                app,
                "윈도우",
                true,
                &[
                    &Known::minimize(app, Some("최소화"))?,
                    &Known::maximize(app, Some("확대/축소"))?,
                    &line()?,
                    &Known::close_window(app, Some("닫기"))?,
                ],
            )?,
        ],
    )
}

/// Tells the page which item was chosen.
pub fn chosen(app: &AppHandle, id: &str) {
    let known = [&PAGES[..], &PERIODS, &OTHER, &FIND].concat();
    // Only words of this file become a part of the script.
    let Some((word, ..)) = known.iter().find(|one| one.0 == id) else {
        return;
    };
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.eval(format!(
            "window.dispatchEvent(new CustomEvent('menu',{{detail:'{word}'}}))"
        ));
    }
}
