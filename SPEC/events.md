# Observations v1

Decision [#115](https://github.com/CharmingGroot/pasu/issues/115) keeps the
guard and analysis contracts independent. [pasu-events](../crates/pasu-events/README.md)
is an explicit workspace selection. Its wire version is independent of SemVer.

- Each JSON line has a 64 KiB limit. The identity is (source, id). Sources
  require adapter-assigned namespaces. Evidence contains an opaque reference.
  Identifiers are nonblank, at most 256 UTF-8 bytes and exclude control characters.
- Timestamps include a clock (Unix or time since boot), nanoseconds and positive
  precision. Use occurrence intervals for association and collection time for
  delivery. Reject overflow and unknown fields or versions.
- A trusted launcher supplies start and optional end records with distinct IDs,
  the same source, run claim and scope (host, boot, cgroup, generation). Use the
  latest possible start and earliest possible end. Match host observations in
  the half-open interval. Identify processes by host, boot, PID and start time.
- Confirm only one observed, fully contained match. An open end, partial quality
  or boundary overlap yields a candidate. Conflicts, missing scope, incomparable
  clocks and unknown quality yield unknown. No decision proves an action.
- Authenticate the source outside the library. Use the application constructor
  to strip supplied host identity, replace source with the adapter namespace and
  validate again. Never infer trust from an event kind or source string.
- The replay example recognizes four-field audit decisions without assigning
  a run or inventing time. A failed replay has no path to change a verdict.
