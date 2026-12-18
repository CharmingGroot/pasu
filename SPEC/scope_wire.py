"""The scope cases as records of event contract version 4.

Each case of `scope-controls/cases.json` is written as the records a
launcher, a broker, a guard and a host collector would have stored, with
the sources the replay is told to trust. `scope-controls/wire.json` is the
output, kept in the tree so that the replay reads fixed bytes.

A case is abstract and a record is not, so three things are fixed here:

- The issuer of a scope, of its answer and of its withdrawal is the source
  of the record. An approver the case trusts is the guard source, and any
  other issuer is a source of its own.
- A launcher states the time of a run on the boot clock. The clock the
  case gives the run is therefore written as the boot clock, and any other
  clock of the case as the unix clock.
- A part a record must hold and the case leaves out is left out here too.
  The reader refuses such a record, and the case says so in `wire`.
"""

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).parent / "scope-controls"
BASE = 100_000
GUARD, LAUNCHER, BROKER, HOST = "pasu-proxy", "pasu.run", "pasu.broker", "pasu.ebpf"
CALL = {"source": "gen_ai.tool.call", "id": "call-1"}
COLLECTED = {"clock": "unix", "ns": 1_800_000_060_000_000_000, "precision_ns": 1000}


def records_of(case):
    scope, run = case["scope"], case["execution"]
    ran_on = run["occurred"]["clock"] if run else "unix"

    def clock(name):
        return "boot" if name == ran_on else "unix"

    def at(ns, precision=1, name=None):
        return {"clock": clock(name or ran_on), "ns": BASE + ns, "precision_ns": precision}

    def time(stated):
        return at(stated["ns"], stated["precision_ns"], stated["clock"])

    def record(source, ident, kind, occurred, version=2, **more):
        base = {
            "version": version,
            "source": source,
            "id": ident,
            "evidence": f"{source}:{ident}",
            "occurred": occurred,
            "collected": COLLECTED,
            "quality": "observed",
            "kind": kind,
        }
        return {**base, **{key: value for key, value in more.items() if value is not None}}

    out = []
    runs = []
    for stated in (scope["run"], run and run["run"]):
        if stated is not None and stated not in runs:
            runs.append(stated)
    if not runs:
        return [], {}
    name = {json.dumps(stated, sort_keys=True): f"run-{n + 1}" for n, stated in enumerate(runs)}
    run_of = lambda stated: name[json.dumps(stated, sort_keys=True)]
    for stated in runs:
        for edge, ns in (("start", -1000), ("end", 1000)):
            kind = f"run_{edge}"
            out.append(record(LAUNCHER, f"{run_of(stated)}:{edge}", kind, at(ns), scope=stated, claimed_run=run_of(stated)))

    policy = lambda digest, rule=None: {
        "semantics_version": scope["policy"]["semantics_version"],
        "files": [{"layer": "default", "digest": f"sha256:{digest}"}],
        **({"rule": rule} if rule else {}),
    }
    unstated = {"state": "not_specified"}
    held = case["policy_at_execution"]
    if held is not None:
        source = GUARD if held["state"] == "verified" else "unverified.guard"
        body = {
            "level": "run",
            "run": (run and run["run"]) or scope["run"],
            "asked": False,
            "policy": policy(held.get("digest", "unverified")),
            "conditions": {key: unstated for key in ("tool", "host", "path", "period", "program")},
        }
        out.append(record(source, "policy-1", "authorization_scope", at(-900), 4, authorization=body))

    requested = scope["requested"]["tool"]
    target = lambda tool: {"tool": tool} if tool is not None else None
    approval = case["approval"]
    decision = scope["decision"]
    if scope["asked"]:
        # The request and its answer are one exchange and name one target.
        # What the scope says was asked for is in the scope record alone.
        asked_for = approval["target"]["tool"] if approval else requested
        key = scope["request_key"] or (approval or {}).get("request_key") or "unkeyed"
        asked_in = approval["decision"] if approval and approval["decision"] != decision else decision
        out.append(record(GUARD, asked_in["id"], "decision", at(-500), 3, verdict="ask", target=target(asked_for), cause=CALL, approval={"request_id": key}))
        if asked_in != decision:
            # The scope names a decision that asked under another key.
            out.append(record(GUARD, decision["id"], "decision", at(-500), 3, verdict="ask", target=target(asked_for), cause=CALL, approval={"request_id": "another-key"}))
        if approval is not None:
            source = GUARD if approval["issuer"] in case["trusted_approvers"] else approval["issuer"]
            approved = approval["answer"] == "approved"
            out.append(
                record(
                    source,
                    "answer-1",
                    "decision",
                    time(approval["at"]),
                    3,
                    verdict="allow" if approved else "deny",
                    target=target(approval["target"]["tool"]),
                    cause=CALL,
                    approval={"request_id": approval["request_key"], "response_kind": "approved" if approved else "denied"},
                )
            )
    else:
        out.append(record(GUARD, decision["id"], "decision", at(-500), verdict="allow", target=target(requested), cause=CALL))

    body = {
        "level": "call",
        "run": scope["run"],
        "decision": decision,
        "asked": scope["asked"],
        "request_id": scope["request_key"] if scope["asked"] else None,
        "requested": target(requested) if scope["asked"] else None,
        "policy": policy(scope["policy"]["digest"], scope["policy"]["rule"]),
        "conditions": scope["conditions"],
        "valid": scope["valid"] and {"clock": clock(scope["valid"]["clock"]), "from_ns": BASE + scope["valid"]["from"], "until_ns": BASE + scope["valid"]["until"]},
    }
    body = {key: value for key, value in body.items() if value is not None}
    out.append(record(scope["ref"]["source"], scope["ref"]["id"], "authorization_scope", at(-499), 4, authorization=body))

    issuer = approval["issuer"] if scope["asked"] and approval else scope["issuer"]
    for n, withdrawal in enumerate(case["withdrawals"]):
        source = GUARD if withdrawal["issuer"] == issuer else withdrawal["issuer"]
        row = record(source, f"revoke-{n + 1}", "authorization_revoked", time(withdrawal["at"]), 4)
        if "scope" in withdrawal:
            row["revokes"] = withdrawal["scope"]
        out.append(row)

    if run is not None:
        worker = {"host": run["run"]["host"], "boot": run["run"]["boot"], "cgroup": 5000, "generation": 1}
        tied = run["decision"]
        if tied is None:
            # Something ran in the run, and no broker says for which call.
            out.append(record(HOST, "untied-1", "process_start", at(100), scope=run["run"], process={"pid": 600, "start_ns": BASE + 100}))
        else:
            call = CALL if tied == decision else {**CALL, "id": "call-other"}
            common = {"scope": worker, "claimed_run": run_of(run["run"]), "cause": call}
            out.append(record(BROKER, "worker-1:start", "run_start", time(run["occurred"]), target=target(run["tool"]), **common))
            out.append(record(BROKER, "worker-1:end", "run_end", at(500), **common))
        seen = (("path", "file_access"), ("program", "process_start"))
        for n, (part, kind) in enumerate(seen):
            if run[part] is None:
                continue
            resolved = run[part]["resolved"]
            view = run[part]["view"]
            row = record(
                HOST,
                f"{part}-1",
                kind,
                at(200 + n),
                4,
                scope=worker,
                process={"pid": 700 + n, "start_ns": BASE + 200 + n},
                target={"path": run[part]["value"]},
                evidence_quality={"run": "observed", "target": "observed" if resolved else "partial"},
            )
            row["quality"] = "observed" if resolved else "partial"
            if view is not None:
                row["view"] = {key: view[key] for key in ("mount_namespace", "root") if key in view}
            out.append(row)
        if run["host"] is not None:
            source = HOST if run["host"]["named_by_guard"] else "app.net"
            out.append(
                record(
                    source,
                    "connect-1",
                    "connect_attempt",
                    at(210),
                    4,
                    scope=worker,
                    process={"pid": 710, "start_ns": BASE + 210},
                    target={"endpoint": {"host": run["host"]["value"], "port": 443}},
                    evidence_quality={"run": "observed", "target": "observed"},
                )
            )
    trust = {
        "launchers": [LAUNCHER],
        "brokers": [BROKER],
        "hosts": [HOST],
        "authorizers": [GUARD] if case["trusted_approvers"] else [],
    }
    return out, trust


def build():
    cases = json.loads((ROOT / "cases.json").read_text())["cases"]
    out = []
    for case in cases:
        records, trust = records_of(case)
        wire = case.get("wire", {})
        out.append(
            {
                "name": case["name"],
                "trust": trust,
                "records": records,
                # What the replay prints for the scope, or that the reader
                # refused the scope record itself.
                "expected": wire.get("result", case["expected"]),
                "rejected": wire.get("rejected", 0),
            }
        )
    return {"note": "Written by SPEC/scope_wire.py from cases.json. Not edited by hand.", "cases": out}


if __name__ == "__main__":
    built = build()
    # One case on a line: the file is read by a program and compared whole.
    rows = ",\n".join(json.dumps(case, separators=(",", ":")) for case in built["cases"])
    text = '{"note":%s,"cases":[\n%s\n]}\n' % (json.dumps(built["note"]), rows)
    if sys.argv[1:] == ["--write"]:
        (ROOT / "wire.json").write_text(text)
    else:
        sys.stdout.write(text)
