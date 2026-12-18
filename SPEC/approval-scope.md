# The scope in force when a call was approved

**Proposed.** Nothing on this page is implemented. It is the design for
[#168](https://github.com/CharmingGroot/pasu/issues/168), written before any code, and
its open points are listed at the end. Until they are decided, a decision
record says a verdict and, since [approval](approval.md), who answered.

## Why a verdict is not enough

A decision record names a tool and says `allow`, `ask` or `deny`. It does not
say which files, which addresses or which period the policy allowed at that
moment. When the policy is changed later and an old run is replayed against
the new one, the scope the run was judged under is gone: the replay answers
for a policy that was not in force.

This page is about recording that scope and reading it back. It adds no
policy syntax, matches no argument before a call runs
([#71](https://github.com/CharmingGroot/pasu/issues/71)) and enforces nothing.

## Two scopes, kept apart

| Scope | Applies to | Comes from |
| --- | --- | --- |
| Run scope | Everything a run does | The policy the guard loaded for the run |
| Call scope | One tool request | The rule that judged it, and an approver's answer when one was asked for |

A call scope never widens a run scope, and neither stands in for the other.

A host record already has a field called `scope`: the host, boot, cgroup and
generation a process ran in. That is where something ran. The scope of this
page is what was allowed, and its record gets a name of its own
([open point 1](#open-points)).

## How a scope is named

| Scope | Named by | Not named by |
| --- | --- | --- |
| Run scope | The run and its generation, as a trusted launcher recorded them | A run identifier an application states |
| Call scope | The issuer and the decision record, by its `(source, id)` | A model's call identifier, a transport request identifier, a tool name |

A rule that allows on its own asks no one. Such a decision has no approval
request key and needs none: the issuer and the decision record name its
scope. The request key of [approval](approval.md) is required only where an
approval was asked for, and there its absence, or the absence of an answer,
leaves the scope not comparable.

A decision and a request that ran are tied by a trusted record of the run
they belong to. Where there is none, or the runs differ, the result is not
comparable. A call identifier seen in two runs carries no scope from one to
the other.

## What a scope record holds

A scope record is written once and never changed. A decision refers to it,
so one policy is recorded once for many decisions.

| Field | Meaning |
| --- | --- |
| Issuer | The guard source that judged, and for an `ask` the approval server that answered |
| Decision | The decision record, by `(source, id)` |
| Request key | Only where an approval was asked for: the key of [approval](approval.md), unique for a guard source |
| Run | The run and generation the decision was made for, where a trusted record gives them |
| Policy reference | For each file the guard loaded, in the order it applied them: the layer (`default` or `user`), the digest of the bytes as loaded, and the version of the parser that read them. The text is not copied |
| Rule | The file, the place of the rule in it, and its name. A fallback is recorded as the fallback, with no name |
| Conditions | For each dimension, what the rule states, in a form that can be compared and holds no text of a call |
| Valid from, valid until | The period `[from, until)` and its clock, where one is stated |

A digest alone does not bring back a policy that is gone. It says only
whether a text at hand is the one that was loaded. So the conditions that a
later reader compares are in the record itself, and the digest is there to
tell two versions apart and to check a text against.

A policy is more than one file: a user's rules are put before the project's
and the stricter fallback is kept. One file's digest therefore does not name
the policy in force, and the reference lists every file. Two rules may have
one name, in one file or in two layers, so a name does not say which rule
judged. The rule is named by its file and its place.

## What is recorded, and what is not guessed

Only what the policy states. A reader must be able to tell these four apart,
so each has a value of its own:

| State | Means |
| --- | --- |
| Not specified | The policy says nothing of this dimension |
| Unrestricted | The policy says every value is allowed |
| Forbidden | The policy says this is not allowed |
| Not supported | The policy states a condition this version cannot record or compare |

Nothing is inferred from a tool's name. A tool called `read_file` has no
allowed path unless a rule states one. A tool description, a skill, an
`AGENTS.md`, a claim of an application and a message from another agent
grant nothing.

## What a scope can be compared with

| Recorded scope | Observed | Comparable? |
| --- | --- | --- |
| A path prefix | A path the kernel resolved, in the same view of the filesystem | Yes, by whole components: `/srv/database` is not under `/srv/data` |
| A path prefix | A path resolved in another view: another mount namespace, a container's root | No |
| A path prefix | No path observed | No |
| A path prefix | A path as the process passed it: relative, or through a link | No. The comparison is reported as not possible, and not as inside or outside |
| A host and port | A connection attempt to an address | Only where the record states the address the name was resolved to at that time |
| A period | An observation whose interval lies across its boundary | No. Reported as on the boundary |
| A child program | A process start with its path | Yes, for the path. Not for what the program then did |

A comparison that is not possible is its own result. It is neither a
departure from the scope nor a sign that the scope was kept.

## The period, checked twice

A scope with a period `[from, until)` is checked against two times, and both
must lie inside it: when the approval was given, and when the request ran.
An approval given at 15 for the period `[10, 20)` does not allow a request
that runs at 20.

| Approval | Run | Result |
| --- | --- | --- |
| Inside | Inside | The target is compared |
| Inside | At or after the end | Expired |
| Inside | An interval that lies across a boundary | On the boundary |
| Outside | Any | Not in force: the answer is not the scope of the request |
| Either on a clock that cannot be compared with the period's | | Unknown |

## Withdrawal

A withdrawal is a record of its own, from the issuer that answered, and
refers to the scope record. The scope record and the decision are not
rewritten: what was allowed at the time stays readable. A withdrawal from
any other source withdraws nothing. A request that ran before the withdrawal
is compared as before, and one that ran after it is reported as withdrawn.

## A policy that changed

A decision is made under the policy in force then. When the request runs
under another, by the references of the two scope records, the result is
reported as a changed policy. It is neither inside the old scope nor
outside the new one.

## Which approval is a call's scope

Five things are different records and stay different: a rule that allows, a
person's answer, a gateway letting a request through, a request reaching a
tool, and a result. An approval is the scope of a request only when all of
these hold:

- the issuer is one the reader trusts for approvals,
- the target and the call the answer names are the ones that were asked for,
- the answer and the run both fall inside the period the scope holds for,
  and it was not withdrawn before the request ran,
- the run of the request and the run of the approval are the same, by a
  trusted record.

After an approval, a changed target, an expiry, a withdrawal, a changed
policy and a request that never ran are each reported as what they are.

## Results

One of these, and no score:

| Result | Means |
| --- | --- |
| `inside` | Every stated condition was compared and held |
| `outside` | A stated condition was compared and did not hold |
| `not_comparable` | The scope cannot be tied to the request, or a condition cannot be compared with what was observed |
| `on_boundary` | The observation interval lies across the start or the end of the period |
| `unknown` | The clocks cannot be compared |
| `expired` | The request ran when the period had ended |
| `not_in_force` | The answer was given outside the period |
| `withdrawn` | The issuer withdrew before the request ran |
| `policy_changed` | The request ran under another policy than the decision |
| `not_executed` | No request reached a tool |

[`scope-controls`](scope-controls) holds a synthetic case for each, with
its expected result, and `test_scope_controls.py` checks them with a
reference comparison. The reference is there to keep the cases and this
page together. It reads no event contract and is no part of a guard.

## What never enters a record

No prompt, no argument text, no credential and no response body. A scope
record holds names, references and times. A check for this is part of the
work.

## Order of work

1. Synthetic policies and cases with the expected scope written out. Done
   with this page, as far as today's syntax goes: a tool and an address,
   each in two versions, two rules of one name, and a layered policy. The
   syntax states no path, no period and no child program, so those
   dimensions are `not_specified` in every expected scope, and the path
   cases use a scope written by hand. A child program has no case yet.
2. The record form and its reader. The four-field audit line and the
   independence of the two contracts
   ([#115](https://github.com/CharmingGroot/pasu/issues/115)) stay as they are.
3. The guard or its audit adapter ties each decision to the scope record.
4. Replay of one incident before and after the policy changed, giving the
   scope of the time. A missing or unverified reference is told apart from a
   refusal.

## The contract

The scope record and the evidence axes of
[#193](https://github.com/CharmingGroot/pasu/issues/193) are one change of the reader,
to contract version 4, made once with the two lock files. What a reader does
with versions 1 to 3 does not change. No new package is added: the record
form belongs to `pasu-events`, the conditions of a rule to `pasu-rules`, and
the tie between a decision and its scope to the audit adapter.

No event contract and no lock file changes before the points below are
decided.

## What is shown, and what is not

Shown: that the synthetic policies are read by `pasu-rules`, the expected
scope of each of their rules, and the expected result of each case under the
reference comparison.

Not shown, and left to step 2 and later: a scope record written by a guard,
its reader, a replay of a real run, a withdrawal record, and a change of
policy during a run.

## Open points

These are decided on the issue before step 2 starts.

1. **The name of the record.** `scope` is taken by the host record. A kind
   of its own, and what it is called.
2. **Where the conditions come from.** `pasu-rules` gives the comparable
   form of a rule, or the audit adapter derives it. The first keeps the
   syntax in one package.
3. **The parser version.** The package version of `pasu-rules`, or a number
   of the policy syntax kept apart from it.
4. **Withdrawal in the first version.** The approval server has no
   withdrawal today. Whether its record form is fixed now and written
   later, or left out of version 4.
5. **The view of a path.** What names it in a record: the mount namespace,
   the container, or the host alone for the first version.
