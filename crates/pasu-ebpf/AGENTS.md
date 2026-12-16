# pasu-ebpf

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Kernel program

Keep kernel code no_std with bounded operations. Preserve the shared map and event layouts. Packet parsing failure must deny. Audit buffer loss must never change the decision.

## Verification

Build via `cargo build -p pasu-egress` in isolated Linux. Run the privileged egress suite on a dedicated test cgroup and record which IPv4 and IPv6 cases ran.

## Observation programs

The fork, exec and connect programs record and never decide. A connect hook returns 1. Never read a tracepoint field at a fixed offset: layouts differ between kernels, so user space supplies offsets from tracefs. Verify with two concurrent `pasu run --events` in the privileged E2E. Filter file opens in the kernel: reporting every open floods the buffer and turns into gaps.
