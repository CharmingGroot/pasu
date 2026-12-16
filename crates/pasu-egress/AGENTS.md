# pasu-egress

Apply the [workspace rules](../../AGENTS.md) and [SPEC](../../SPEC/README.md) first.

## Kernel guard lifecycle

Use only a dedicated test cgroup. Never target the root cgroup. Check attachment, cleanup, map contents and the shared event layout. Use the AuditSink contract in the library.

## Verification

Follow the [Linux CI sequence](../../.github/workflows/ci.yml). Run `cargo test -p pasu-egress --lib` and the privileged egress E2E. Verify allow and deny results independently of audit delivery.
