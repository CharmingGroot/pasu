# pasu-proxy

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Provider boundary

Keep provider parsing separate from policy evaluation. Wire concrete inspectors in the binary. Check streaming and ordinary responses, including malformed and unsupported input. Read the [provider recipe](../../.github/skills/add-llm-provider.md) for new formats. Preserve fail-closed guard behavior.

## Verification

Run `cargo test -p pasu-proxy` and build with `--no-default-features`, then each inspector separately. Exercise the relevant wire and approval tests.
