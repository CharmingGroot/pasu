# pasu-rules

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Policy evaluation

Preserve ordered first-match evaluation and the default deny behavior. Keep YAML parsing and kernel allowlist conversion here. Report unrepresentable rules and reject unsupported defaults.

## Verification

Run `cargo test -p pasu-rules`. Cover overlapping matches, empty rules, user overrides and the generated IPv4 and IPv6 policy. Check both CLI and daemon consumers when conversion changes.
