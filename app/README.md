# pasu desktop app

Shows what a `pasu-server` received, what the events are and what the
correlation rules found. The app contains its screens; the server only sends
data.

| Folder | Contents |
|---|---|
| `src/`, `style.css` | The screens, written with Leptos and compiled to WebAssembly |
| `shell/` | The window, written with Tauri: requests to the server and the token |

## Connection

The app asks for the address of the server and its API token on the first
start. The token goes into the keychain of the system, the address into the
configuration folder of the app. An address must use `https`, except for a
server on the same computer. The app reads version 1 of the API and says so
when the server has another one.

The screens never get the token and cannot name an address. They ask the window
for one of the resources listed in `shell/src/server.rs`.

For a server on the same computer, both can be given on the command line. They
are not saved.

```bash
pasu-app --address http://127.0.0.1:8787 --token-file ./api.token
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
  Earlier versions open as a change of the current one.

Names and icons of connectors, kinds and rules come from the `names.yaml` of
the connector bundles, with the overview. Without a name the id is shown.
`src/names.rs` has the icons that a bundle can choose from.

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

The result is not signed. The folder is a workspace of its own, so a build of
the server or the guards does not compile it.

```bash
cd app
cargo test
cargo clippy -p pasu-app-ui --target wasm32-unknown-unknown -- -D warnings
```
