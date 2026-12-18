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

## What a scope record holds

The least that lets a later reader say what was allowed, and by whom:

| Field | Meaning |
| --- | --- |
| Issuer | The guard source that judged, and for an `ask` the approval server that answered |
| Request key | The approval request key of [approval](approval.md), unique for a guard source. Not a model's call identifier and not a transport request identifier |
| Policy reference | A version label and an unchanging reference to the policy text, such as its digest. The text is not copied into the record |
| Rule | Which rule of that policy matched, by name |
| Target | What the rule names: a tool, a path prefix, a host and port, a child program |
| Allowed action | What may be done to the target, as the rule states it |
| Valid from, valid until | The period the scope holds for, when the policy states one |
| Withdrawn | When it was withdrawn, if it was |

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
| A path prefix | A path the kernel resolved | Yes |
| A path prefix | A path as the process passed it: relative, or through a link | No. The comparison is reported as not possible, and not as inside or outside |
| A host and port | A connection attempt to an address | Only where the record states the address the name was resolved to at that time |
| A period | An observation whose interval lies across its boundary | No. Reported as on the boundary |
| A child program | A process start with its path | Yes, for the path. Not for what the program then did |

A comparison that is not possible is its own result. It is neither a
departure from the scope nor a sign that the scope was kept.

## Which approval is a call's scope

Five things are different records and stay different: a rule that allows, a
person's answer, a gateway letting a request through, a request reaching a
tool, and a result. An approval is the scope of a request only when all of
these hold:

- the issuer is one the reader trusts for approvals,
- the target and the call the answer names are the ones that were asked for,
- the answer falls inside the period the scope holds for and was not
  withdrawn before the request ran,
- the run of the request and the run of the approval are the same. A call
  identifier that appears in two runs carries no scope from one to the other.

After an approval, a changed target, an expiry, a withdrawal and a request
that never ran are each reported as what they are.

## What never enters a record

No prompt, no argument text, no credential and no response body. A scope
record holds names, references and times. A check for this is part of the
work.

## Order of work

1. Synthetic policies for a file target, an address and port, and a child
   program, each in two versions, with the expected scope written out.
2. The record form and its reader. The four-field audit line and the
   independence of the two contracts
   ([#115](https://github.com/CharmingGroot/pasu/issues/115)) stay as they are.
3. The guard or its audit adapter ties each decision to the policy version.
4. Replay of one incident before and after the policy changed, giving the
   scope of the time. A missing or unverified reference is told apart from a
   refusal.

## Open points

These are decided on the issue before step 2 starts.

1. **Where the scope is recorded.** A field of the decision record, or a
   record kind of its own that a decision refers to. The second keeps a
   policy version recorded once for many decisions.
2. **The policy reference.** A digest of the policy file as loaded, of its
   parsed form, or of the one rule. A policy today has no version label.
3. **The contract version.** [Evidence axes](https://github.com/CharmingGroot/pasu/issues/193)
   change the same contract. Both are designed apart, and the change to the
   shared contract and to the two lock files is made once.
4. **Withdrawal.** Whether a withdrawal is a record of the guard, of the
   approval server, or out of scope for the first version.
5. **Which packages.** `pasu-core`, `pasu-events` and `pasu-rules` are named
   by the issue. No new package is added.
