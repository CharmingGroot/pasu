# Registry rollout proposal

[Task #126](https://github.com/CharmingGroot/pasu/issues/126) covers planning.
Only `pasu-events 0.3.0` has been published. Keep the current
[publisher](publishing.md) restricted to that package. The following order
is a proposal for fourteen other packages, including the journal draft.
Each row requires a separate release decision. No dates or new versions
are assigned here.

## Portable packages

Within each stage, prepare packages concurrently. Publish one at a time.
Wait for each prerequisite version to resolve from crates.io before
verifying a dependent package, including optional and build dependencies.

| Stage | Package | Required pasu packages | Acceptance check |
| --- | --- | --- | --- |
| A | `pasu-core` | None | Compile a downstream guard with a custom rule engine and a failing audit sink. Verify denial survives. |
| A | `pasu-pii-kr` | None | Integrate [#136](https://github.com/CharmingGroot/pasu/issues/136). Verify all four feature combinations, packaged fixtures and the regex-only dependency limit without YAML. |
| B | `pasu-rules` | `pasu-core` | Validate policy parsing, failure cases and the public YAML error type. |
| B | `pasu-ui` | `pasu-core` | Verify packaged assets, approval forms and access checks. |
| B | `pasu-audit` | `pasu-core` | Test default and `otel` builds and failed writes. |
| B | `pasu-inspect-presidio` | `pasu-core` | Verify recognizer fixtures and explicit conversion losses. |
| B | `pasu-inspect-pii-kr` | `pasu-core`, `pasu-pii-kr` | Test inspector output and UTF-8 spans through the public API. |
| C | `pasu-proxy` | `pasu-core`, `pasu-rules`, `pasu-ui`, `pasu-inspect-pii-kr`, `pasu-inspect-presidio` | Build without inspectors, with each separately and with both. Test the library and installed binary. |

The proxy declares both inspectors as optional normal dependencies. Its
tests also use the Korean inspector directly. Include the inspectors in
the registry plan even for deployments that turn both off.

## Separate tracks

| Track | Package | Required pasu packages | Release constraint |
| --- | --- | --- | --- |
| Storage | `pasu-journal` | `pasu-events` | [Draft #130](https://github.com/CharmingGroot/pasu/pull/130), v0.4. Keep `publish = false` until API review, approval, SQLite version checks, replay and loss tests pass. |
| Linux 1 | `pasu-ebpf-common` | None | Verify kernel and userspace ABI, including the optional `user` feature. |
| Linux 2 | `pasu-ebpf` | `pasu-ebpf-common` | Validate the kernel target using nightly and bpf-linker. This is the kernel program. |
| Linux 3 | `pasu-egress` | `pasu-core`, `pasu-audit`, `pasu-ebpf-common`, `pasu-ebpf` | Resolve the kernel build input in an isolated registry consumer and run privileged Linux E2E. |
| Linux 4 | `pasu-cli` | `pasu-audit`, `pasu-egress`, `pasu-rules` | Verify the installed `pasu` command and process lifecycle. |
| Linux 4 | `pasu-daemon` | `pasu-audit`, `pasu-egress`, `pasu-rules` | Verify policy loading, startup failure and shutdown on Linux. |

The storage track can proceed independently of A–C. Keep Linux distribution
on its existing path until both blockers are resolved.

1. Replace the five Git-only Aya declarations with verified registry versions
   and recheck toolchains, ABI and kernel tests.
2. [The egress build script](../crates/pasu-egress/build.rs) looks for
   `pasu-ebpf` in workspace metadata with `--no-deps`. A registry consumer
   lacks that workspace member. Validate the packaging design with an
   isolated consumer before committing to a registry release. The kernel
   and userspace binaries also share the name `pasu-egress`.

## Checklist for each proposed release

1. Record the package, maintainer, proposed version, compatibility review,
   prerequisites and rollback owner in a tracking issue. Check registry
   ownership and name availability. The thirteen existing guard packages
   declare 0.2.0. Review internal version requirements together, including
   optional, development and build edges, before changing any version.
2. Complete descriptions and package READMEs for core, rules, UI, audit,
   proxy and the Linux packages. Add repository metadata for the proxy and
   Linux packages. Declare the tested Rust minimum for the PII scanner.
3. Inspect the archive from a clean checkout. Include license text, examples,
   required assets and synthetic fixtures. Exclude local instructions, logs,
   credentials and user rules. Run the crate guide checks, dependency review
   and portable tests on Rust 1.86 and stable. Test the unpacked archive
   outside the source tree.
4. After dependencies resolve, run the checks below for one package. A
   workspace packaging test can use sibling packages. Repeat in a fresh
   consumer with registry dependencies and no path or patch overrides.
5. Require maintainer approval for the exact commit and version. Follow the
   [first publication procedure](publishing.md#bootstrap-for-a-future-approved-crate).
   Verify the checksum, owner, docs and a fresh install before advancing.
   Stop on any failure, inspect registry state and record the recovery.
   A published version cannot be overwritten. Review yanking separately
   and ship a corrected version when necessary.

```bash
crate=pasu-core
cargo metadata --locked --no-deps --format-version 1
cargo package --locked --list -p "$crate"
cargo package --locked -p "$crate"
cargo publish --dry-run --locked --registry crates-io -p "$crate"
```

## Automation decision before expansion

The current version check compares a stable `vX.Y.Z` tag with
`pasu-events`. Image builds also listen to `v*`. Keep those triggers and
the existing allowlist unchanged during planning. For independent releases,
consider a protected package-specific tag outside `v*`, such as
`crate-pasu-core-0.3.0`. The example does not reserve a version.

Before enabling a new tag format, update tag protection and the
`crates-io` environment together. Test the exact package allowlist, tag
and manifest match, main ancestry, duplicate releases, image isolation and
rejection of unknown names. Register the trusted publisher for each package
with `CharmingGroot/pasu`, `release.yml` and `crates-io`. Require approval
per package and limit OIDC write permission to the publish job.
