# Approval

Decision [#159](https://github.com/CharmingGroot/pasu/issues/159): an `Ask`
becomes an allow only through an approval that names a verified approver.
The wire form of what is recorded is in [events.md](events.md).

The [scope](approval-scope.md) in force when a call was approved is a record
of contract version 4. It is read and replayed, and no guard writes it yet.

## Who answered

- An approver states who answered in `ApprovalResponse::actor`. It sets the
  field where the answer was received and the credential verified. A name
  the browser, a header or a plugin supplied is not an identity.
- **Two things are checked in two places.** The approver authenticates: it
  decides whether a credential is genuine and current. The guard checks only
  that the name can be an identifier: not blank, at most 256 bytes, no
  control character. The guard cannot tell a genuine name from an invented
  one, and passing its check proves no identity.
- A name that fails the guard's check is taken as no name, before the
  verdict. The decision, the audit line and the stored record then agree: the
  response approved, nobody was identified, the action was denied.

| Response | Name | Guard, by default | Recorded |
| --- | --- | --- | --- |
| Approved | Usable | Allow | The name |
| Approved | None, or not an identifier | Deny, `actor_unidentified` | No name |
| Anything else | Any | Deny | The name if usable |

What the rules allow or deny on their own never reaches an approver and is
unchanged by any of this.

## Approvers written before the contract

- An approver that implements `Approver::approve` alone returns a `bool`. Its
  `true` is an approval by nobody and its `false` a refusal of unknown kind
  (`unclassified`). Neither is recorded as a person's decision.
- `Guard::require_identified_approver(false)` accepts an approval by nobody.
  It exists for an embedder that is moving its approver to
  `Approver::respond`, for as long as that takes. It never turns such an
  approval into an identified one: the record names nobody. The proxy and the
  console that pasu ships do not use it.

## The console

- Opening the console needs the access token. Answering, to approve or to
  deny, needs an approver's own credential and a registration that is current
  at the moment the answer is applied. An answer without either leaves the
  request waiting.
- With no approver registered a request ends as `error` and is denied. That
  is not a person's refusal.
- A sign-in lasts 12 hours. That is the life of a session, not of the
  credential: a token is valid until its entry is removed or replaced.
  Removing or replacing an entry ends that approver's sessions. Credential
  expiry and limits on sign-in attempts are not provided and belong to
  [#70](https://github.com/CharmingGroot/pasu/issues/70).
- Issue credentials with `pasu-proxy --issue-approver`. The registry holds a
  digest, and a digest says nothing about the token it was made from: an
  entry added by hand for a short or guessable token is accepted like any
  other.
- The identifier names a credential the operator issued. It does not prove
  which person used it.

## Checks

`cargo test --locked -p pasu-core -p pasu-ui -p pasu-proxy`,
`cargo test --locked -p pasu-audit --features journal` and
`cargo test --locked --manifest-path SPEC/approval-compat/Cargo.toml`.
