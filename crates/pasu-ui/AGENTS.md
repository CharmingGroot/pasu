# pasu-ui

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Approval, audit and egress views

Keep pages self-contained. Escape text and attribute values, preserve form names and POST destinations, and provide visible keyboard focus. A missing guard or empty feed gives no evidence of safety. Keep the admin socket protocol separate from kernel code.

## Verification

Run `cargo test -p pasu-ui` and exercise `ui_demo` with synthetic data on loopback. Check timeout, unknown approval IDs, malformed values, long rows and the optional egress tab. Test mobile and desktop layouts.
