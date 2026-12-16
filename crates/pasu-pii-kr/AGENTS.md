# pasu-pii-kr

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Standalone scanning

Keep the scanner independent of pasu. Preserve rule identifiers, UTF-8 byte boundaries and user overrides. Use synthetic examples only. See the [rule guide](README.md).

## Verification

Follow [PII CI](../../.github/workflows/pii.yml). Test the default features and `--no-default-features` alone, with `ko` and with `yaml`. Without `yaml`, regex must be the only direct normal dependency.
