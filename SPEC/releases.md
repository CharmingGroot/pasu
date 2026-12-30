# Release plan

Scope is tracked in [GitHub milestones](https://github.com/CharmingGroot/pasu/milestones).
The [interoperability plan](agent-interoperability.md) defines the limits of optional integrations.
Versions are targets. Dates, tags and publication require a separate release decision.

| Target | Issues | Exit criteria |
| --- | --- | --- |
| [v0.3](https://github.com/CharmingGroot/pasu/milestone/1) | [Boundary decision](https://github.com/CharmingGroot/pasu/issues/115), [composition checks](https://github.com/CharmingGroot/pasu/issues/116), [event contract](https://github.com/CharmingGroot/pasu/issues/117) | Resolve the contract boundary, test independent guard combinations and replay old and new records without changing existing guard behavior. |
| [v0.4](https://github.com/CharmingGroot/pasu/milestone/2) Observation and replay | [Journal](https://github.com/CharmingGroot/pasu/issues/118), [runtime attribution](https://github.com/CharmingGroot/pasu/issues/119), [journal wiring](https://github.com/CharmingGroot/pasu/issues/148), [contract v2](https://github.com/CharmingGroot/pasu/issues/152) | Reproduce restart behavior. Verify attribution and gaps across two concurrent runs on isolated Linux. Do not confirm an individual call on a shared worker. Compare OpenSandbox lifecycle evidence separately. |
| [v0.5](https://github.com/CharmingGroot/pasu/milestone/3) Run attribution and evidence levels | [Evidence levels](https://github.com/CharmingGroot/pasu/issues/165), [shared-worker controls](https://github.com/CharmingGroot/pasu/issues/166), [relations and incidents](https://github.com/CharmingGroot/pasu/issues/120), [dedicated worker study](https://github.com/CharmingGroot/pasu/issues/167), [GenAI conventions](https://github.com/CharmingGroot/pasu/issues/155), [hash chain](https://github.com/CharmingGroot/pasu/issues/158), [approver identity](https://github.com/CharmingGroot/pasu/issues/159), [timeline](https://github.com/CharmingGroot/pasu/issues/149), [GenAI replay](https://github.com/CharmingGroot/pasu/issues/194) | Zero misattributed calls on the controls, with every expected run membership kept. Show the source and limits of each record. A failed dedicated-worker study is a valid result. Keep the MCP study separate from local replay. |
| [v0.6](https://github.com/CharmingGroot/pasu/milestone/4) Approval scope | [Scope records](https://github.com/CharmingGroot/pasu/issues/168), [scope departures](https://github.com/CharmingGroot/pasu/issues/169), [run and target quality](https://github.com/CharmingGroot/pasu/issues/193), [optional SDK](https://github.com/CharmingGroot/pasu/issues/206), [gateway study](https://github.com/CharmingGroot/pasu/issues/218) | Reproduce the policy in force at approval. Evaluate the run and each call separately. A call without enough evidence stays unknown. No automatic enforcement. The optional studies do not gate local comparisons. |
| [v0.7](https://github.com/CharmingGroot/pasu/milestone/5) Risk evaluation | [Scoring](https://github.com/CharmingGroot/pasu/issues/121) | Reproduce a verdict version and each contribution from the same records, without double counting. A collection gap is not a zero score. Treat retries separately from duplicate delivery. |
| [v0.8](https://github.com/CharmingGroot/pasu/milestone/6) External sources and export | [Input adapters](https://github.com/CharmingGroot/pasu/issues/170), [SIEM and OpenTelemetry export](https://github.com/CharmingGroot/pasu/issues/171), [read-only MCP queries](https://github.com/CharmingGroot/pasu/issues/219) | Keep local analysis complete without a remote collector. Export evidence, gaps and trust levels. A remote failure never reaches a guard verdict. Restrict queries to authorized report fields. |

The event contract follows the decision in #115. Storage and runtime
attribution feed the relations of v0.5, which follow the
[evidence levels](observation.md#evidence-levels). Approval scope builds on run
relations, and scoring on verdicts and their evidence.
[Improvement of scoring candidates](https://github.com/CharmingGroot/pasu/issues/122) waits for independent evaluation
data and has no target. Automatic response to a risk score is not scheduled.
Keep [operational metrics](https://github.com/CharmingGroot/pasu/issues/69) and
[per-run drop summaries](https://github.com/CharmingGroot/pasu/issues/92) in
their original issues.

Package boundaries in v0.5 follow [the responsibilities](README.md#responsibilities),
tracked in [#175](https://github.com/CharmingGroot/pasu/issues/175): composition checks in [#176](https://github.com/CharmingGroot/pasu/issues/176), the proxy
split decision in [#177](https://github.com/CharmingGroot/pasu/issues/177), egress modules in [#178](https://github.com/CharmingGroot/pasu/issues/178) and the
registry lists in [#179](https://github.com/CharmingGroot/pasu/issues/179). Moving or renaming packages
([#181](https://github.com/CharmingGroot/pasu/issues/181)) has no target.

Analysis never requires a change to agent source. It works without an external
SIEM. The guard and analysis contracts stay independent: `pasu-core` and
`pasu-events` do not import each other.

## v0.3 work sequence

1. **Workspace rules and composition** — #116. Index package guides, verify
   declared dependencies and resolve feature combinations against the lockfile.
   Follow the independent contracts adopted in #115.
2. **Documentation and console** — [#123](https://github.com/CharmingGroot/pasu/issues/123)
   covers the shared mark, Korean and English introductions, local demo and
   scope. [#124](https://github.com/CharmingGroot/pasu/issues/124) covers
   approvals, audit and egress. Compare both marks, then check form submissions,
   keyboard focus, long values and failure states at desktop and mobile widths.
   Keep authentication changes independent and rerun access tests on integration.
3. **Event contract** — after #115, use #117 to test old JSONL, unsupported
   versions, missing metadata and concurrent runs. Record observed evidence
   separately from a proposed action. Do not introduce a scoring dependency.
4. **Registry** — [#126](https://github.com/CharmingGroot/pasu/issues/126). Publish the nine portable packages at one shared version. Integrate [#142](https://github.com/CharmingGroot/pasu/issues/142) first, since earlier revisions of `pasu-ui` have no authentication. Follow [publishing](publishing.md). See the [rollout](crate-rollout.md) for the packages left out.
5. **Release checks** — record test results on each task. Use an isolated
   per-task directory, temporary files and target cache on the shared macOS
   test host over Tailscale. Do not publish hostnames, addresses or credentials.
   Record macOS and privileged Linux results separately. Check the integration
   branch before a release decision.

## Tracking changes

- Search existing open work and closed decisions first. Use one decision per
  issue. Include background, alternatives, decision and consequences. Apply
  `type:decision` and `status:open-question` until resolved. Record the outcome,
  remove the status and close the decision. Link a superseding decision if needed.
- For work, use `type:task` or `type:bug`, a relevant `layer:*` or `area:*`,
  and the target milestone. Include background, scope, prerequisites and testable
  acceptance criteria. Use `status:deferred` for unscheduled work. Keep new
  tracking issues in Korean and the specification in English.
- Use one scoped branch per change from the target release branch. Reference
  the task and any related decision in the PR. Match its milestone and relevant
  labels. Include the test environment, results and untested cases. Record progress
  on the task when the PR targets a release branch. Verify issue closure after
  integration instead of assuming a merge into a non-default branch closed it.
- Keep the existing [contribution rules](../CONTRIBUTING.md) for sign-off,
  review, branch protection and releases. A milestone does not authorize a
  publish, a merge to main or an automatic change to guard policy.
