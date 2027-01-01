# pasu desktop app

Shows what a `pasu-server` received, what the events are and what the
correlation rules found. The app contains its screens; the server only sends
data.

| Folder | Contents |
|---|---|
| `src/`, `style.css` | The screens, written with Leptos and compiled to WebAssembly |
| `shell/` | The window, written with Tauri: requests to the server and the session |

## Connection

A person signs in with a name and a password, also on the same computer. The
server keeps the accounts. To make the first one, or another, choose 계정
만들기 and give the API token of the server; 비밀번호 재설정 replaces a
forgotten password in the same way. The session goes into the keychain of the
system, the address and the name into the configuration folder of the app. An
address must use `https`, except for a
server on the same computer. The app reads version 1 of the API and says so
when the server has another one.

The screens never get the token of the session and cannot name an address. They
ask the window for one of the resources listed in `shell/src/server.rs`. They do
get the address of the server and the new token of a connector, to show both to
the person who sets up its sender.

An address can be given on the command line. Then the session is not saved, and
the app asks for the password at each start.

```bash
pasu-app --address http://127.0.0.1:8787
```

## Screens

- **현황**: connectors, kinds of events, rules and incidents, with the number of
  events that went from one to the other. The numbers are read every 5 seconds.
  When something new arrived, it moves along the lines once and the numbers
  count up. Light crosses a rule that found something and goes on to the
  incidents. `src/motion.rs` has the order and the times. Nothing moves when the
  system asks for less motion.
- **인시던트**: incidents by state, each with its events, a graph of who acted
  on what and what was done. Here an incident is started and resolved with a
  verdict. Waiting and running ones are shown however old they are, resolved
  ones only when that was in the period.
- **이벤트**: all events, newest first, narrowed by connector and kind.
- **관리**: the files of every connector bundle, found by connector, kind, rule
  or playbook, with what is before and after each. A changed bundle is checked
  after a pause: problems name the file and the line, and the last records show
  how many events would get another kind. 변경 확인 then shows the lines that
  differ, the kinds, rules and playbooks that the change reaches, and those
  playbooks that would start without a person. Nothing is in use before 적용.
  Earlier versions open as a change of the current one. 커넥터 추가 lists the
  bundles that come with the server; an added one shows the address and, once,
  the token for its sender, and when the first record came. 예시로 만들기 drafts
  a bundle from pasted JSON records: the fields, severities and names of kinds
  can be changed while the events made from the sample are shown. 연결 has the
  address of each connector, and replaces the token of an added one or removes
  it.

Names and icons of connectors, kinds and rules come from the `names.yaml` of
the connector bundles, with the overview. Without a name the id is shown.
`src/names.rs` has the icons that a bundle can choose from.

The end of the menu shows who is signed in and the version of the app. It opens
the address of the server, the theme, 저장 공간, 비밀번호 변경 and 로그아웃.
저장 공간 shows the disk of the server and how many events were removed or
refused. It is also in the menu while the disk has too little room.

## Notifications

On macOS the app shows the alerts of the server in the notification center, and
says when the server does not answer for a minute. They name the rule or the
connector, never an account or an address, as a locked screen shows them too.
Pressing one opens the incident or the connector. What came while the app was
closed is shown as one number. 관리 > 알림 shows whether macOS allows them and
turns off single kinds.

Closing the window keeps the app in the menu bar. 종료 there or ⌘Q ends it, and
nothing is shown after that. The system refuses notifications of an app that
lies in a temporary folder.

## Shortcuts

The menu bar of macOS shows them. On Windows and Linux there is no menu yet,
and only the keys in the lists work.

| Keys | What they do |
|---|---|
| ⌘1, ⌘2, ⌘3, ⌘4, ⌘5 | 현황, 인시던트, 자산, 이벤트, 관리 |
| ⌥⌘1, ⌥⌘2, ⌥⌘3 | the last hour, day or week |
| ⌘[ or Esc | close what is open, or go back |
| ⌘R | ask the server at once |
| ⌘F, ⇧⌘F | search a list, open its filter |
| ↑, ↓, Enter | choose a row of a list and open it |

No shortcut changes the state of an incident.

## Build

Needs the target `wasm32-unknown-unknown`, `trunk`, `tauri-cli` and the
`wasm-bindgen` command in the version that `Cargo.toml` names.

```bash
cd app/shell
cargo tauri build --bundles app
```

With `--target universal-apple-darwin --bundles app,dmg` the result is the
installer, for both kinds of Mac and macOS 13.1 or later.
`python3 check_installer.py FILE.dmg` opens it and starts the app inside. The
workflow [app.yml](../.github/workflows/app.yml) does both for a release tag.

The app has no signature of an Apple developer. macOS refuses a downloaded copy
at the first start; 시스템 설정 > 개인정보 보호 및 보안 > 그래도 열기 allows it.
It also asks again for the keychain after every update. The folder is a
workspace of its own, so a build of the server or the guards does not compile
it.

```bash
cd app
cargo test
cargo clippy -p pasu-app-ui --target wasm32-unknown-unknown -- -D warnings
```
