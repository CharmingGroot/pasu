# pasu-ebpf-common

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Shared kernel ABI

Keep this crate no_std and pointer-free at the ABI. Preserve representation, field order, byte order and the userspace feature boundary. Coordinate layout changes with the kernel writer and userspace reader.

## Verification

Check the byte layout on both sides. Build the kernel target and run the Linux drop-event E2E after ABI changes.
