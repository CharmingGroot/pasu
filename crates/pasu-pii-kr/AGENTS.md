# pasu-pii-kr

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Standalone scanning

Keep the scanner independent of pasu. Preserve rule identifiers, UTF-8 byte boundaries and user overrides. Use synthetic examples only. See the [rule guide](README.md).

## Verification

Follow [PII CI](../../.github/workflows/pii.yml). Test default and `--no-default-features --features ko --lib` configurations. The latter must have regex as its only direct normal dependency.
