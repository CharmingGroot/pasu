# pasu-ui

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Approval, audit and egress views

Keep pages self-contained. Escape text and attribute values, preserve form names and POST destinations, and provide visible keyboard focus. A missing guard or empty feed gives no evidence of safety.

The access token opens the console and an approver token answers. Keep them
apart: no path may turn the access token, a queue number or a value the browser
supplies into an approver. Check the approver's registration immediately
before an answer is applied, and leave the request waiting when the check
fails. Never put a token, a digest or a session value in a URL, a page, a log
or an error. Keep the admin socket protocol separate from kernel code.

## Run timeline

`/runs` reads one analysis report and nothing else. Keep it read-only: no
form that posts and no route that writes. Take every state and every time
from the report, never from the text of an identifier, and show a state as a
word. A missing list is an empty one, and a missing check is `not verified`.
Keep the list's filter, order, page and chosen row in the address so the way
back restores them. Do not add a dependency on an analysis package. A report
file is read again for each page. When it cannot be read, say so and show no
run: never the last report read and never an empty list.

## Verification

Run `cargo test -p pasu-ui` and exercise `ui_demo` with synthetic data on loopback. Check timeout, unknown approval IDs, an unregistered and a revoked approver, a second answer, malformed values, long rows and the optional egress tab. Test mobile and desktop layouts.
