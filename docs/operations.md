# Running pasu

## Pick the boundary

Run the proxy to inspect supported model responses and optionally check prompt
text. An agent that talks to the provider directly is outside this path. Run the
kernel guard separately to restrict the addresses reachable from a dedicated
Linux cgroup. A connection to an allowed address can still carry sensitive data.

For a private deployment, set the model upstream and any optional telemetry
destinations to your own services. Check DNS and egress policy for each process.
The proxy forwards actual requests to the configured upstream.

## Proxy container

Build from the repository root. The example uses the default upstream in the
[proxy image](../deploy/proxy/Dockerfile). Review the policy and destination
before sending a request.

```sh
docker build -f deploy/proxy/Dockerfile -t pasu-proxy .
docker run --rm -p 127.0.0.1:8788:8788 \
  -v "$PWD/deploy/rules.yaml:/etc/pasu/rules.yaml:ro" pasu-proxy
```

In the client shell, set `OPENAI_BASE_URL=http://127.0.0.1:8788/v1` for clients
that support that variable. For other clients, configure the provider URL
directly. See the [sidecar example](../deploy/proxy/k8s-sidecar.yaml) for a
shared pod.

## Guard and administration

The [deployment guide](deployment.md) covers cgroup selection. Run the agent
with an appropriate unprivileged identity. The guard's privileges and the
agent's privileges are separate concerns. Avoid launching untrusted workloads
as root. For a direct loader configuration, use a dedicated existing cgroup.

```sh
sudo pasu-egress --cgroup-path /sys/fs/cgroup/my-agent --allow-domain api.openai.com
```

For a disposable Linux test environment, see [the container demo](../deploy/demo.sh).

```sh
docker build -f deploy/Dockerfile -t pasu-egress:latest .
./deploy/demo.sh
```

Enable the optional control socket with `--admin-socket /run/pasu.sock` only
where access is restricted to trusted operators. The socket changes live
policy. Keep it out of the workload's reach. These examples use a documentation
address and require `socat`.

```sh
echo status | socat - UNIX-CONNECT:/run/pasu.sock
echo 'allow 192.0.2.9' | socat - UNIX-CONNECT:/run/pasu.sock
echo 'deny 192.0.2.9' | socat - UNIX-CONNECT:/run/pasu.sock
```

The console prints a URL carrying an access token at startup. Open it once to
reach the console. Requests without the token are refused. Keep the startup
output away from the guarded agent.

The access token does not let its holder answer. Each approver signs in on the
console with a token of their own:

```sh
echo 'approvers:' > approvers.yaml
pasu-proxy --issue-approver alice >> approvers.yaml   # the token is printed on stderr, once
pasu-proxy --policy rules.yaml --ui 127.0.0.1:8789 --approvers approvers.yaml ...
```

- The file holds a SHA-256 digest per approver and never a token. Deliver each
  token over a channel the guarded agent cannot read.
- To replace a token, issue a new one for the same `id` and replace the entry.
  To revoke, remove the entry. Both apply to the next answer without a
  restart, and end that approver's sessions.
- Without `--approvers`, or with an empty or unreadable file, every request
  that needs approval is denied and the console says approvals are
  unavailable.
- The recorded `id` names the credential that answered. It does not prove
  which person used it.
- A sign-in lasts 12 hours. That is the session, not the credential: a token
  stays valid until its entry is removed or replaced. There is no credential
  expiry and no limit on sign-in attempts.
- Add entries with `--issue-approver`. The file holds only a digest, so an
  entry written by hand for a weak token cannot be told from a strong one.
- When upgrading from 0.3, register approvers before relying on approvals: the
  access token alone approved there and does not here.

The console provides approvals at `/` and recent decisions at `/audit`.
The optional `/egress` page requires a host that mounts an
[`EgressUi`](../crates/pasu-ui/src/dashboard.rs) with an admin client.
A policy file shown on that page is a read-only view. Check the live filter
and active IPs separately. The [local demo](../crates/pasu-ui/examples/ui_demo.rs)
uses a mock socket.

## Audit and extension points

The host selects an `AuditSink` for JSONL, in-memory records or optional
OTLP span export. A quiet feed cannot prove that no actions took place.
A request held for approval takes two rows: `ask` when it is held, then `allow`
or `deny` with the answer. An `ask` without an answer was cancelled or
interrupted. Exclude `ask` when counting final decisions.

See [adapting pasu](adapting.md) for inspector and policy contracts and
[the custom format test](../crates/pasu-proxy/tests/custom_wire_format.rs)
for a working provider example.
