# The scope in force when a call was approved

**Read and replayed, not yet written.** The design for
[#168](https://github.com/CharmingGroot/pasu/issues/168), with the decisions taken on
the issue listed at the end. `pasu-events` reads the scope and its withdrawal
as part of [contract version 4](events.md), and `pasu-analyze replay` prints
the result for each call scope. No guard writes these records yet: a
decision record says a verdict and, since [approval](approval.md), who
answered.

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
generation a process ran in. That is where something ran, and it keeps its
name. The scope of this page is what was allowed. Its record is a kind of
its own, `authorization_scope`, which says whether it is of a run or of a
call. Every reference between records is the structured pair
`(source, id)`.

## How a scope is named

| Scope | Named by | Not named by |
| --- | --- | --- |
| Run scope | The run and its generation, as a trusted launcher recorded them | A run identifier an application states |
| Call scope | The issuer and the decision record, by its `(source, id)` | A model's call identifier, a transport request identifier, a tool name |

A rule that allows on its own asks no one. Such a decision has no approval
request key and needs none: the issuer and the decision record name its
scope, and no answer is read for it.

Where an approval was asked for, the answer is a record of its own and is
compared with the scope part by part. It is the scope's answer only when
all of these are in the answer itself and agree:

- it came by a path, and from an issuer, that the one who runs the analysis
  named as trusted for approvals,
- the decision record and the request key it answers are the scope's,
- the target it names is the one the request asked for,
- it says approved.

The request that was asked for is recorded with the scope, apart from the
conditions of the policy. A policy may allow every tool. A person's answer
is still for one request, so the request asked for, the one answered and
the one that ran are compared with each other whatever the policy states.
Where the tool that ran was not recorded, or is another one, the run is not
tied to the answer and the result is not comparable. It is not reported as
a departure: nothing shows that the approved request is the one that ran.

This is the request binding and the conflict rule of
[approval](approval.md), used again and not restated. A missing key, a
missing answer, another key, another decision, another target and an issuer
that was not named leave the scope not comparable. A refusal that was
followed by a run is outside.

A decision and a request that ran are tied by trusted records: of the run
and generation they belong to, and of the decision the request ran under.
Where either is missing, or they differ, the result is not comparable. The
same tool name and a near time are no tie. A call identifier seen in two runs carries no
scope from one to the other. Nothing else stands in for this tie: an answer
and a run that only look alike are not compared.

## What a scope record holds

A scope record is written once and never changed. A decision refers to it,
so one policy is recorded once for many decisions.

| Field | Meaning |
| --- | --- |
| Reference | The record's own `(source, id)`, which a decision, an answer and a withdrawal name |
| Requested | Where an approval was asked for: the target of the request, apart from the conditions below |
| Issuer | The guard source that judged, and for an `ask` the approval server that answered |
| Decision | The decision record, by `(source, id)` |
| Request key | Only where an approval was asked for: the key of [approval](approval.md), unique for a guard source |
| Run | The run and generation the decision was made for, where a trusted record gives them |
| Policy reference | For each file the guard loaded, in the order it applied them: the layer (`default` or `user`), the digest of the bytes as loaded, and `policy_semantics_version`. The text is not copied |
| Rule | The file, the place of the rule in it, and its name. A fallback is recorded as the fallback, with no name |
| Conditions | For each dimension, what the rule states, in a form that can be compared and holds no text of a call |
| Valid from, valid until | The period `[from, until)` and its clock, where one is stated |

A digest alone does not bring back a policy that is gone. It says only
whether a text at hand is the one that was loaded. So the conditions that a
later reader compares are in the record itself, and the digest is there to
tell two versions apart and to check a text against.

`policy_semantics_version` starts at 1 and is kept apart from the package
version. It goes up when the same input is read another way or the order of
the layers changes, and at no other time.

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

The result is inside only when every condition the scope states was
compared and held. A condition that cannot be compared is never passed
over.

| Stated | Observed | Result for that condition |
| --- | --- | --- |
| Not specified | Anything | None. The condition is not part of the comparison |
| Unrestricted | Something | Holds |
| Forbidden | Something | Does not hold |
| Unrestricted or forbidden | Nothing | Not comparable. That nothing was seen does not show that nothing was done |
| Not supported | Anything | Not comparable |
| An exact tool | The tool of the request | Holds when the names are the same |
| An exact tool | No tool recorded | Not comparable. A missing observation is no departure |
| An exact host | A name the guard recorded for the connection | Holds for that name, and for no name under it |
| A host suffix `.example.test` | A name the guard recorded | Holds for `example.test` and for a name that ends with `.example.test`. `badexample.test` does not |
| A host | An address alone, or a name only an application states | Not comparable |
| A path prefix | A resolved path of the same view | By whole components: `/srv/database` is not under `/srv/data`. The prefix `/` holds every resolved path of its view |
| A path prefix | A path as the process passed it, one that still has `.` or `..`, a path of another view, or none | Not comparable |
| A child program | A process start with its resolved path, in the same view | Holds for that path. It says nothing of what the program then did |
| A child program | No process start, or one of another view | Not comparable |

One condition that was compared and did not hold makes the result outside,
whatever the others are. Otherwise one that cannot be compared makes it not
comparable.

Two paths are of the same view only when a trusted Linux collector recorded,
for both, the same host, the same boot, the same mount namespace by its
identifier and its start, and the same filesystem root. Each part must be
there on both sides: a part missing on both is not a part that is the same.
An identifier seen again with another start, another root and a view that
was not recorded whole are each not comparable. A path that is inside says the name is under the
prefix. It does not say which file object was reached.

A comparison that is not possible is its own result. It is neither a
departure from the scope nor a sign that the scope was kept.

## Order in time

Every time is an interval `[ns, ns + precision)` on a named clock. One
interval is before another only when it ended at or before the other began.

An approval allows nothing that ran before it, whether or not the scope
states a period:

| Answer and run | Result |
| --- | --- |
| The answer ended at or before the run began | The order holds |
| The run ended at or before the answer began | Not in force |
| The two intervals overlap | On the boundary |
| Clocks that cannot be compared | Unknown |

A scope with a period `[from, until)` is checked against two times, and both
must lie inside it: when the answer was given, and when the request ran. An
answer given at 15 for the period `[10, 20)` does not allow a request that
runs at 20.

| Against the period | The answer | The run |
| --- | --- | --- |
| Inside | The order holds | The target is compared |
| Wholly before the start | Not in force | Not in force |
| At or after the end | Not in force | Expired |
| Across a boundary | On the boundary | On the boundary |
| A clock that cannot be compared | Unknown | Unknown |

When more than one of these is found, what is known to end the scope is
reported before what is not known: not in force, expired, withdrawn, then
unknown, then on the boundary.

## Withdrawal

A withdrawal is a record of its own, of the kind `authorization_revoked`.
It holds the issuer, the reference of the scope it withdraws, and a time
with its precision. The scope record and the decision are not rewritten:
what was allowed at the time stays readable.

It withdraws a scope only when it comes from the issuer that gave that
scope, the approver for an answer and the guard for a rule alone, and names
that scope by its reference.

| Withdrawal | Result |
| --- | --- |
| From another source | Nothing is withdrawn |
| Of another scope, by a whole `(source, id)` | Nothing is withdrawn for this one |
| From the issuer, with no reference, a null one, or one that lacks its source or its identifier | Not comparable: what it withdrew is not known |
| Ended at or before the run began | Withdrawn |
| Began at or after the run ended | The run is compared as before |
| Overlaps the run | On the boundary |
| On a clock that cannot be compared | Unknown |

That no withdrawal is among the records is not shown as proof that there
was none. The reader of version 4 reads this record and replays synthetic
ones. An approval server that writes it comes later.

## A policy that changed

A decision is made under the policy in force then. Which policy was in
force when the request ran is known only from a verified reference.

| At the run | Result |
| --- | --- |
| A verified reference, the same as the decision's | The scope is compared |
| A verified reference to another policy | Changed policy. Neither inside the old scope nor outside the new one |
| A reference that is not verified, or none | Not comparable. An unverified reference is not a change |

## Which approval is a call's scope

Five things are different records and stay different: a rule that allows, a
person's answer, a gateway letting a request through, a request reaching a
tool, and a result. An approval is the scope of a request only when all of
these hold:

- the issuer is one the reader trusts for approvals,
- the target and the call the answer names are the ones that were asked for,
- the answer names the decision record and the request key of the scope,
- the answer came before the run, and both fall inside the period the scope
  holds for,
- it was not withdrawn before the request ran,
- the run of the request and the run of the approval are the same, by a
  trusted record.

After an approval, a changed target, an expiry, a withdrawal, a changed
policy and a request that never ran are each reported as what they are.

## Results

One of these, and no score:

| Result | Means |
| --- | --- |
| `inside` | Every stated condition was compared and held |
| `outside` | A stated condition was compared and did not hold, or the approver refused |
| `not_comparable` | The scope cannot be tied to the request, or a condition cannot be compared with what was observed |
| `on_boundary` | The observation interval lies across the start or the end of the period |
| `unknown` | The clocks cannot be compared |
| `expired` | The request ran when the period had ended |
| `not_in_force` | The request ran before the answer or before the period, or the answer was given outside the period |
| `withdrawn` | The issuer withdrew before the request ran |
| `policy_changed` | The request ran under another policy than the decision, by a verified reference |
| `not_executed` | No request reached a tool |

[`scope-controls`](scope-controls) holds a synthetic case for each, with
its expected result, and `test_scope_controls.py` checks them with a
reference comparison. The reference is there to keep the cases and this
page together. It reads no event contract and is no part of a guard.

## How the records are read

The comparison above is stated for a scope, an answer and a run. In records
it rests on these, and on nothing else:

| Part | Record |
| --- | --- |
| The scope and its issuer | An `authorization_scope` of level `call`. The issuer is its source, which must be named with `--authorization-source` |
| The decision | The `decision` record the scope names, of the same source. Its `cause` names the call. A decision that asked belongs to a scope that says an approval was asked for, and one the rules made alone to a scope that says none was. A decision that denies allows nothing: when its request ran the result is outside |
| The answer | The approval of [events](events.md#reading-approvals-back) for the scope's request key: one request and one answer of the issuer's source that agree. The request is the scope's decision. The request and the answer each state the target themselves: one that only the other names is not one both agreed on |
| The run of the scope | A lifetime a launcher recorded for the scope's host, boot, cgroup and generation |
| The request that ran | One worker a trusted broker recorded for the same call in that run. Its start record names the tool and gives the time. The shared call identifier finds the worker and proves nothing more: when another decision of the issuer carries the same call, or another scope names the same decision, none of them is compared |
| What it did | Host records confirmed inside that worker. A path or a program is resolved, and a host is a name, only on a record of a named host collector whose target evidence is `observed`. An address is no name |
| The policy at the run | The `authorization_scope` of level `run` that the issuer recorded for that run and that is known to be the latest before the request ran. Another statement that says something else, and is not known to have come before it or after the run, leaves the policy unknown: how two record identifiers sort decides nothing |
| The scope of the run | That same record. Its conditions, its period and its withdrawal are compared together with those of the call scope, and both must hold: a call scope never widens the scope of its run |
| A withdrawal | An `authorization_revoked` of the issuer that names the call scope or the scope of its run |

A request did not run only when a broker was named, the run is closed, the
run holds no worker and no host record outside one, no broker record of the
run has a part missing, and no worker anywhere names the call. Otherwise
something may have run that is tied to nothing, and the result is not
comparable. With no broker named nothing is said of what ran.

A scope is inside, and a request never ran, only where nothing that was
recorded is in doubt. Each of these leaves the result not comparable, with
its reason: a run with no end record, records lost over the worker, two
different records under one identity where either may be a withdrawal, a
scope, a decision for the call or a lifetime, and input left out at a limit.
Two records in conflict that touch none of these take nothing away. A result
that rests on a record that was read, such as an expiry, a withdrawal or a
refusal, stands.

Where some input was not read, a scope is not reported as inside and a
request not as one that never ran: the withdrawal, or the run, may be among
what was refused. The result is then not comparable, with the reason
`input_incomplete`. The text, the JSON and the analysis a caller of the
library holds say the same.

A guard records the time of a decision on the unix clock and a launcher
records a run on the boot clock. Until a trusted record relates the two, an
answer or a period on the unix clock cannot be ordered against a run, and
the result is unknown. The cases are replayed with every time of a case on
one clock.

[`scope-controls/wire.json`](scope-controls/wire.json) holds every case as such
records, written by `scope_wire.py`, and `pasu-analyze` replays them. A case
with a record the reader refuses says so in `wire`.

## What never enters a record

No prompt, no argument text, no credential and no response body. A scope
record holds names, references and times. A check for this is part of the
work.

## Order of work

1. Synthetic policies and cases with the expected scope written out. Done
   with this page, as far as today's syntax goes: a tool and an address,
   each in two versions, two rules of one name, and a layered policy. The
   syntax states no path, no period and no child program, so those
   dimensions are `not_specified` in every expected scope, and the path,
   period and child program cases use a scope written by hand. No policy
   syntax is added for them.
2. The record form and its reader. Done: contract version 4. The four-field
   audit line and the independence of the two contracts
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
form belongs to `pasu-events`, the reading of a rule's conditions and its
place to `pasu-rules`, and the tie between a decision and its scope to the
audit adapter.

The reader of version 4 is one change for both designs. No package is
added and no dependency changes, so the lock files are as they were.

## What is shown, and what is not

Shown: that the synthetic policies are read by `pasu-rules`, the expected
scope of each of their rules, and the expected result of each case under the
reference comparison.

Shown since the reader: every case replayed by `pasu-analyze` from records
of contract version 4, with the result and its reason, and the records of a
case that the reader refuses.

Not shown: a scope or a withdrawal written by a guard, a replay of a real
run, a change of policy during a run on a real host, and the view of a path
as a Linux collector records it.

## Decisions

Recorded on the [issue](https://github.com/CharmingGroot/pasu/issues/168) and used above:

1. The host `scope` keeps its name. The new record kind is
   `authorization_scope`, of a run or of a call, with `(source, id)`
   references.
2. `pasu-rules` gives the conditions of a rule and its place. The audit
   adapter ties them to a decision. `pasu-events` holds the record form.
3. `policy_semantics_version` starts at 1, apart from the package version.
4. Version 4 reads `authorization_revoked` and replays synthetic records. A
   server that writes it comes later.
5. Paths are compared only within one view, as recorded by a trusted Linux
   collector.
