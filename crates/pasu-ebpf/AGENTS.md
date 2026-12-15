# pasu-ebpf

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Kernel program

Keep kernel code no_std with bounded operations. Preserve the shared map and event layouts. Packet parsing failure must deny. Audit buffer loss must never change the decision.

## Verification

Build via `cargo build -p pasu-egress` in isolated Linux. Run the privileged egress suite on a dedicated test cgroup and record which IPv4 and IPv6 cases ran.
