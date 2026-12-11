# Agent sandbox network

With `WORKER_AGENT_SANDBOX` on, each agent session's shell commands run in
their own container. The worker attaches those containers to the
`oasm-agent-sandbox` bridge network, which it creates with inter-container
traffic disabled (`com.docker.network.bridge.enable_icc=false`). One session
(on a shared worker, possibly another tenant's) therefore cannot reach another
session's sandbox or the connector containers on Docker's default bridge.

If the network cannot be created (for example, the engine refuses), the worker
logs it and falls back to the default bridge.

## What the worker cannot block on its own

Sandbox traffic is not routed through the egress proxy, and the sandbox has no
capabilities to filter its own traffic. Through the bridge gateway it can still
reach:

- services on the Docker host that listen on all interfaces;
- the cloud metadata endpoint (`169.254.169.254`);
- private networks routed from the host.

On a shared worker, block these on the host. Docker leaves the `DOCKER-USER`
chain to the operator. Find the bridge's interface with
`docker network inspect oasm-agent-sandbox -f '{{.Id}}'`; the interface is
`br-` plus the first 12 characters of that id. Then:

```bash
IF=br-<first 12 characters of the network id>
iptables -I DOCKER-USER -i "$IF" -d 169.254.0.0/16 -j DROP
iptables -I DOCKER-USER -i "$IF" -d 10.0.0.0/8 -j DROP
iptables -I DOCKER-USER -i "$IF" -d 172.16.0.0/12 -j DROP
iptables -I DOCKER-USER -i "$IF" -d 192.168.0.0/16 -j DROP
iptables -I INPUT -i "$IF" -j DROP
```

The last rule stops sandboxes from reaching services on the host itself. It
also blocks DNS answered by the host, so keep it only if the daemon's DNS for
the network is external, or allow the resolver first.

## Scans that bypass the egress proxy

Built-in host tools and connectors with manifest `egress: direct` (raw port
scanners) do not go through the egress proxy. On a shared worker
(`WORKER_AGENT_SANDBOX` on) the worker checks their target before it runs
them. It refuses a target that is a non-public IP or range, a loopback or
cloud metadata name, or a name that resolves to a non-public address. Ranges
listed in `WORKER_EGRESS_ALLOW` stay allowed. The same check covers every
connector while the egress proxy is off or failed to start.

The tool never resolves a checked name again, so a name whose DNS answer
changes after the check (DNS rebinding) cannot move the scan to a private
address:

- a connector container gets the checked addresses in its `/etc/hosts`
  (Docker `ExtraHosts`), and a warm container is reused only for a job pinned
  to the same addresses;
- built-in `naabu` gets the checked IP in place of the name;
- built-in `httpx` goes through a worker proxy that checks every address it
  dials after DNS, which also covers redirects to a private address;
- built-in `subfinder | dnsx` only sends DNS queries.

Any other built-in command whose target is a name is refused on a shared
worker. A connector can still dial other names it finds while it runs (a
crawler following links), which only the egress proxy or the firewall rules
above can stop: keep such connectors on the proxy, not `egress: direct`.
