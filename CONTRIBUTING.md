# Contributing to pasu

Thanks for helping build pasu. It's a security tool, so a few rules keep it
trustworthy. (Maintainer/AI working rules live in [CLAUDE.md](CLAUDE.md); this is
the short version for contributors.)

Working with a coding agent? Point it at [AGENTS.md](AGENTS.md) — it has the
orientation, build/test commands, and step-by-step recipes for common changes
(under [`.github/skills/`](.github/skills/)).

## Ground rules

- Follow [SPEC/conventions.md](SPEC/conventions.md) for issues, commits, PRs
  and review replies. Use formal Korean, explicit subjects and concise lists.
  Use `type(scope): 한국어 변경 요약` for commit and PR titles.
- **DCO sign-off**: commit with `git commit -s` (you certify you wrote it).
  Contribute under your own name — no AI-authorship attribution.
- **Branch → PR → CI green → merge.** No direct pushes to `main`.
- **One PR = one problem.** Keep changes isolated and reviewable.

## Templates

1. Choose the [bug, task or decision form](.github/ISSUE_TEMPLATE).
2. Use [the commit template](.gitmessage) with `git commit -s -t .gitmessage`.
3. Fill out the [PR template](.github/PULL_REQUEST_TEMPLATE.md) and check the
   release branch, related issue, labels, milestone and test evidence.

## Tests are mandatory (this is a security tool)

- Rule/logic changes need regression tests: **fail before the fix, pass after.**
- **TP + TN pairs**: prove a dangerous action is blocked *and* a legitimate one
  still passes (no over-blocking / false-positive regressions).
- **Bypass tests**: prove *enforcing > cooperative* — e.g. a tool that bypasses
  the in-process hook with its own egress is still dropped by the kernel.
- **fail-closed**: if the guard cannot operate, deny. Don't add fail-open paths
  for convenience.

## Building

| target | toolchain | command |
|--------|-----------|---------|
| portable crates (core, rules, ui, audit, proxy) | stable | `cargo test` |
| eBPF stack (egress, ebpf) | Linux + nightly + `bpf-linker` | `cargo build -p pasu-egress` |

The eBPF stack is kept out of `default-members`, so `cargo test` and the stable
CI job stay green without a bpf toolchain.

## Architecture rules

- Start with [SPEC/README.md](SPEC/README.md) for the current package graph,
  combinations and checks. Read the [local guides](SPEC/README.md#crate-guides)
  for every affected crate. Follow [the release plan](SPEC/releases.md) when
  reporting work. Open design proposals do not change the current graph.
- Implementations live behind traits (`RuleEngine`, `Layer`, `Approver`,
  `AuditSink`) so they stay swappable.
- If a change would break a crate boundary or a trait abstraction — **stop and
  propose a redesign** rather than coupling things ad hoc.

## Getting help

- **Bugs / features** → open a GitHub Issue.
- **Design decisions** → use the decision issue form and compare alternatives.
- **Questions** → open a GitHub Discussion.
- **Security vulnerabilities** → **do not** open a public issue; see
  [SECURITY.md](SECURITY.md).
