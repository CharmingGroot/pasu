# OpenSandbox lifetimes and host cgroups

An experiment for [#119](https://github.com/CharmingGroot/pasu/issues/119): how far the
lifetime identifier of an external sandbox can be followed to a host cgroup,
and where a sandbox's denied connection is then recorded. The sandbox runtime
is [OpenSandbox](https://open-sandbox.ai/architecture/) on one Docker host.

This directory is an experiment. Nothing here is a pasu feature, no default
of pasu changes because of it, and OpenSandbox is no dependency of this
repository. The table below is what was measured with the versions named. It
is not a statement that pasu supports OpenSandbox.

## What is here

| File | Role |
| --- | --- |
| `measure.py` | Creates sandboxes, attaches one `pasu-daemon` to each container's cgroup and reports what each guard recorded |
| `attribution.py` | The check for a wrong attribution, on its own so that it is tested where nothing is installed |
| `policy.yaml` | The guard's policy: default deny, with the Docker bridge gateway allowed |
| `test_measure.py` | The measurement as checks. Skipped unless asked for |

## Versions and setup

| Part | Version |
| --- | --- |
| System | Ubuntu 26.04, Linux 7.0 arm64, cgroup v2 with the systemd driver |
| Docker Engine | 29.1.3 |
| `opensandbox-server` | 1.3.0, runtime `docker`, network mode `bridge` |
| `opensandbox` (Python SDK) | 1.3.1 |
| Images | `opensandbox/execd:v1.1.0`, `opensandbox/egress:v1.1.7`, `alpine:3.20` |

```sh
pip install opensandbox-server==1.3.0 opensandbox
opensandbox-server init-config sandbox.toml --example docker
# On a host of its own, bound to loopback, with no key:
OPENSANDBOX_INSECURE_SERVER=YES SANDBOX_CONFIG_PATH=sandbox.toml opensandbox-server
PASU_OPENSANDBOX=1 PASU_DAEMON_BIN=... PASU_ANALYZE_BIN=... \
    python SPEC/experiments/opensandbox/test_measure.py -v
```

Every connection is tried to an address of TEST-NET-3, which is never
routed. No model, no key of a provider and no data of a real system is used.

## From the identifier to the cgroup

| Step | Found | Trust |
| --- | --- | --- |
| Sandbox identifier | A UUID the server gives | The server's word |
| Container | Named `sandbox-<identifier>`, with the label `opensandbox.io/id` | Docker's record on this host |
| Container generation | The container identifier and its creation time | Docker's record |
| Host and boot | The host's boot identifier | The host |
| Cgroup | `system.slice/docker-<container identifier>.scope`, and the container's process is in that very cgroup by `/proc/<pid>/cgroup` | The host |

Inside the sandbox the cgroup reads `0::/`: the guest cannot say which host
cgroup it is in. The table is built on the host, from Docker, and not from
anything the guest reports.

## Measured

Three runs with the same result.

| Case | Expected | Found | Wrongly attributed | Missing |
| --- | --- | --- | --- | --- |
| Each sandbox tries a destination of its own | Each destination in its own sandbox's record and in no other | So found | None | None |
| Two sandboxes try one destination at the same time | The destination once in each guard's record | So found, as denied. The two attempts ran over the same interval | Not determinable: see below | None |
| Pause, then resume | The same container and cgroup | The same container and cgroup. An attempt after the resume is in the same guard's record | None | None |
| Destroy, then create again | Another sandbox | A new identifier, container and cgroup. The old container and cgroup are gone | None | The new sandbox's attempt, made with no guard on it, is in no record |
| A sandbox with an egress sidecar | Two containers | Two containers and two cgroups. The sandbox shares the sidecar's network. The sidecar is labelled `opensandbox.io/egress-sidecar-for` and carries no identifier label of its own | None | None |
| An attempt by the sandbox's own process, with a sidecar | Recorded on the sandbox's cgroup | Recorded by the sandbox's guard. The sidecar's guard recorded nothing | None | None |

## What this shows, and its limits

- **Wrong attribution is checked with destinations of their own.** Each
  sandbox tries an address no other sandbox tries. A record of it in another
  guard's journal would be a wrong attribution that can be seen, and the
  check for it fails when two such records change places. None was found.
- **One destination tried by both says less.** Each guard then holds a
  record like the other's. They are counts for each guard: two records that
  are alike could change places and nothing here would show it. What keeps
  them apart is that each guard is attached to one cgroup and stores only
  what that cgroup's processes tried.

- An attempt is given to a sandbox through the cgroup the guard was attached
  to. The link from a sandbox identifier to that cgroup rests on Docker's
  record on the same host, read while the container exists.
- A recreated sandbox is another sandbox. Nothing ties it to the old one but
  the caller's own bookkeeping, and no record of the old cgroup speaks for it.
  An attempt made while no guard is attached is **unknown**, not absent.
- A guard with a default-deny policy on a sandbox's cgroup cuts the sandbox
  off from its own server: the sandbox's control channel answers through the
  Docker bridge gateway. `policy.yaml` allows that one peer. With the
  repository's example policy, commands in the sandbox timed out.
- A connection denied on the sandbox's cgroup says that a process in that
  container tried it. It does not say which request to the sandbox caused it.

## Not run, and not claimed

| Case | State |
| --- | --- |
| A name looked up through the sidecar, and traffic the sidecar itself sends | Not run. Every attempt here names an address |
| A sandbox identifier reused for a new sandbox | Not run. The server gives the identifiers |
| Lifetime records lost between the server and the host | Not run |
| A remote or microVM runtime, where the host cannot see the guest's cgroup | Not run, and not claimed |
| Kubernetes | Not run |
| x86-64 and Linux 6.x | Not run |
| Allowed connections | Not recorded by `pasu-daemon`, which stores what it refused |

Container labels other than the identifier can hold a credential of the
sandbox, and so can its environment. The script asks Docker for seven named
fields and for nothing else. A synthetic value put in one sandbox's
environment and metadata is checked to be in no part of the result.
