//! The menu bar of macOS. It names the shortcuts, so the screens do not.

use tauri::menu::{AboutMetadata, Menu, MenuItem, PredefinedMenuItem as Known, Submenu};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, Wry};

/// What the app does itself, in the menu of the icon.
const OPEN: &str = "open";
const QUIT: &str = "quit";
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

/// The icon in the menu bar. It is there without a window too.
pub fn icon(app: &AppHandle) -> tauri::Result<()> {
    let name = app.package_info().name.clone();
    let item =
        |id, text: &str| MenuItem::with_id(app, id, format!("{name} {text}"), true, None::<&str>);
    let menu = Menu::with_items(app, &[&item(OPEN, "열기")?, &item(QUIT, "종료")?])?;
    TrayIconBuilder::new()
        .icon_templated(tauri::include_image!("icons/tray.png"))
        .tooltip(&name)
        .menu(&menu)
        .build(app)?;
    Ok(())
}

pub fn open_window(app: &AppHandle) {
    let _ = app.show();
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Closes the window as a person sees it. The app goes on with alerts.
pub fn hide_window(window: &tauri::Window) {
    if !window.is_fullscreen().unwrap_or(false) {
        let _ = window.hide();
        return;
    }
    // A full screen stays black when its window is hidden. It takes a moment
    // to leave it.
    let _ = window.set_fullscreen(false);
    let window = window.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(1));
        let _ = window.hide();
    });
}

/// Tells the page which item was chosen.
pub fn chosen(app: &AppHandle, id: &str) {
    match id {
        OPEN => return open_window(app),
        QUIT => return app.exit(0),
        _ => {}
    }
    let known = [&PAGES[..], &PERIODS, &OTHER, &FIND].concat();
    // Only words of this file become a part of the script.
    let Some((word, ..)) = known.iter().find(|one| one.0 == id) else {
        return;
    };
    tell(app, word);
}

/// Sends the page a word of this program.
pub fn tell(app: &AppHandle, word: &'static str) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.eval(format!(
            "window.dispatchEvent(new CustomEvent('menu',{{detail:'{word}'}}))"
        ));
    }
}
