# pasu-pii-kr

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Standalone scanning

Keep the scanner independent of pasu: only `src/inspector.rs`, behind the `inspector` feature, may use `pasu-core`, and the feature stays off by default. Preserve rule identifiers, UTF-8 byte boundaries and user overrides. Use synthetic examples only. See the [rule guide](README.md).

## Inspector adapter

Map every match to an Inspector finding with the correct rule and byte range. Keep scanner logic out of the adapter and policy decisions in the host. Never copy the matched value into metadata.

## Verification

Follow [PII CI](../../.github/workflows/pii.yml). Test the default features and `--no-default-features` alone, with `ko`, with `yaml` and with `inspector`. Without `yaml` and `inspector`, regex must be the only direct normal dependency. Cover multibyte input, repeated matches and ordinary text through the adapter, and proxy integration with only `pii-kr` enabled.
