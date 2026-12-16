# Issue, commit and pull request conventions

Use this guide for pasu issues, commit messages, PRs, review comments and squash
messages. Write repository documentation in English. Use Korean for project
tracking and commit descriptions. Keep identifiers, commands and quoted errors
in their original form.

## Local handoff

- If `worklog/README.md` exists, open the receipt for the current issue before
  editing. Check the current branch, worktree owner, Git status and PR head.
  Resolve conflicting ownership before resuming a checkout.
- Keep separate receipts per issue. Record the base, current commit, changed
  paths, commands, results, pending checks and the next action at each handoff.
  Distinguish local changes, pushes, reviews, merges and publication.
- The checkout root may link `worklog` to a shared local directory. Keep the
  durable copy outside disposable worktrees. Exclude it from Git, builds and
  transfers. Never record tokens, customer inputs or raw security events.
- Treat receipts as local context. Verify approvals and remote state separately.
  Publish only reviewed summaries on the relevant issue and PR.

## Writing

- Use written Korean declaratives ending in `-다`. Use short noun phrases for
  issue titles and action summaries for commit and PR subjects.
- Name the actor or component when the subject could be ambiguous. Remove
  conversational filler, greetings, vague pronouns and unsupported claims.
- State the shared object once. Combine related verbs or split independent
  outcomes into separate bullets. Do not repeat a title as the opening sentence.
- Give each paragraph one purpose. Separate headings, paragraphs, lists and
  fenced blocks with blank lines. Use one short paragraph per topic. Split a
  longer explanation under descriptive headings.
- Number ordered steps. Use bullets for independent changes, alternatives and
  findings. Use checkboxes for verifiable completion criteria. Keep one check or
  action per item. Use a table for comparable results across environments.
- Put code identifiers in backticks. Use language-tagged fences for commands,
  configuration and output. Include synthetic data only. Remove credentials,
  private addresses, local paths and customer information before publication.

| Problem | Avoid | Prefer |
| --- | --- | --- |
| Conversational phrasing | 일단 테스트를 돌려 봤는데 잘 됩니다. | 승인 화면 테스트 18건이 통과했다. |
| Ambiguous reference | 이걸 받아서 거기에 저장한다. | 저널이 감사 이벤트를 SQLite에 저장한다. |
| Repeated object | 이벤트를 검증한 뒤 이벤트를 저장한다. | 이벤트를 검증한 뒤 저장한다. |
| Repeated action | 변경 사항으로 정책 설정을 변경했다. | 기본 정책을 관찰 전용으로 설정했다. |
| Unverifiable claim | 성능이 크게 개선됐다. | 같은 입력에서 처리 시간의 중앙값이 12ms에서 9ms로 감소했다. |

The examples illustrate style. Report only measured results in a real change.

## Issues

1. Search open work and closed decisions by component. Reference related work
   and extend the existing issue if the acceptance criteria match.
2. Select a form. Name the affected component and observable outcome. Omit
   label prefixes, trailing punctuation and phrases such as `작업 요청`.
3. During triage, apply exactly one type and at least one relevant `layer:*`
   or `area:*` label. Assign the target milestone. Use `status:deferred` for
   unscheduled work without a milestone. A maintainer supplies missing metadata
   when the reporter lacks permissions.
4. Record prerequisites and acceptance criteria. Link each PR and its test
   evidence to the task. Keep unfinished conditions visible.

| Form | Initial labels | Example title |
| --- | --- | --- |
| [Bug](../.github/ISSUE_TEMPLATE/bug-report.yml) | `type:bug` | 승인 대기 중 자동 새로고침으로 입력 초점 소실 |
| [Task](../.github/ISSUE_TEMPLATE/task.yml) | `type:task` | 감사 목록의 모바일 사유 표시 개선 |
| [Decision](../.github/ISSUE_TEMPLATE/decision.yml) | `type:decision`, `status:open-question` | 가드와 관측 이벤트 계약의 의존 방향 |

For decisions, compare alternatives, affected interfaces and costs. After review,
record the choice, rationale and consequences, remove `status:open-question`
and close the decision. Link superseding decisions in both directions.
Use [private reporting](../SECURITY.md) for security vulnerabilities.

## Commits

Use [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/).
pasu requires a lowercase scope and a Korean summary. Use a short action phrase without final punctuation. Aim for a subject
that fits on one line in the history. Keep one change per commit. Leave a blank line before the body and before trailers.

```text
fix(ui): 승인 검토 중 자동 새로고침 중단

페이지가 갱신되면 검토 중인 요청에서 키보드 초점이 사라진다.

- 대기열이 비어 있을 때만 화면을 자동 갱신한다.
- 검토 중인 화면에는 수동 갱신 버튼을 제공한다.

Refs: #124
```

- Select the type by effect. Use `feat` for a capability, `fix` for a defect,
  `refactor` for an internal change, `perf` for measured performance work,
  `test` for test coverage, `docs` for documentation, `ci` or `build` for
  automation, `chore` for maintenance and `revert` for a rollback.
- Select one primary scope, usually the crate name without `pasu-` such as
  `ui`, `proxy`, `ebpf-common` or `inspect-pii-kr`. Use `spec`, `docs`, `ci`,
  `repo` or `release` for cross-cutting work.
- For an incompatible change, mark the subject with `!` before the colon and
  include a `BREAKING CHANGE:` footer with the impact and migration steps.
- Reference a task with `Refs: #N`. Sign each commit with `git commit -s` under
  the contributor's own identity after reviewing the [DCO](https://developercertificate.org/).
  Never copy someone else's sign-off. Do not add AI attribution.
- Use the [commit template](../.gitmessage) for a single invocation with
  `git commit -s -t .gitmessage`. No global Git configuration is needed.

## Pull requests

1. Use the commit subject format for the PR title. Select Draft for unfinished
   work. Keep the title suitable for a squash commit.
2. Target the active `release/vX.Y` branch. For stacked work, name the parent
   PR, explain the dependency and update the base after integration.
3. Apply the task milestone and relevant labels. Fill in the [PR template](../.github/PULL_REQUEST_TEMPLATE.md).
   Describe the reason once, list observable changes and identify compatibility
   effects, migrations or release notes. Remove irrelevant sections.
4. Include test environment, commands, results, skipped checks and reasons.
   For behavior changes, record the failing case and the passing regression.
   Include positive and negative controls and any relevant guard bypass tests.
   For UI changes, include desktop and narrow-screen evidence with synthetic data.
5. Use `Refs #N` for related decisions and release-branch tasks. Record the PR
   link, merge commit and CI result on the issue. Verify completion explicitly.
   Reserve `Closes #N` for a PR targeting the default branch that fulfills all
   acceptance criteria. [GitHub closing keywords](https://docs.github.com/en/issues/tracking-your-work-with-issues/using-issues/linking-a-pull-request-to-an-issue)
   do not link or close issues on release-branch PRs.
6. Address reviews point by point. State the affected behavior, evidence and
   remaining limitations. Before merging, verify CI, approval and sign-off.
   Only the maintainer merges the release branch into `main`.

## PR example

Use this example for structure only. Replace the issue reference and test
evidence with the current task and actual results.

```markdown
## 배경

승인 요청을 읽는 동안 페이지가 갱신되면 키보드 초점이 사라진다.

## 변경 사항

- 승인 대기열이 비어 있을 때만 자동 갱신한다.
- 검토 화면에 수동 갱신 버튼을 추가한다.

## 관련 이슈

- Refs #124

## 검증

1. 승인 요청 두 건을 등록한다.
2. 첫 번째 승인 버튼에 키보드 초점을 둔다.
3. 갱신 주기가 지난 후 초점과 요청 순서를 확인한다.

- 자동 갱신 중단 회귀 검사 통과
- Linux 커널 검증 미실행. 변경 범위는 화면 렌더링에 한정된다.
```

## Final review

- [ ] Each section contributes new information. Paragraphs and lists have blank lines.
- [ ] The subject, object and affected component are clear without repeated nouns.
- [ ] Ordered steps, independent items and acceptance checks use distinct list styles.
- [ ] Issue references, labels, target branch and milestone match the work.
- [ ] Validation claims match recorded evidence. Examples contain no private data.
