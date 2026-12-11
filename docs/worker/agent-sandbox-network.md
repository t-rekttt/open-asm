# Agent sandbox network

With `WORKER_AGENT_SANDBOX` on, each agent session's shell commands run in
their own container. The worker attaches those containers to the
`oasm-agent-sandbox` bridge network, which it creates with inter-container
traffic disabled (`com.docker.network.bridge.enable_icc=false`). One session
(on a shared worker, possibly another tenant's) therefore cannot reach another
session's sandbox or the connector containers on Docker's default bridge.

If the network cannot be created (for example, the engine refuses), the worker
logs it and falls back to the default bridge; with the firewall on, sandboxes
are then refused, since the default bridge cannot be filtered on its own.

## Firewall

Sandbox traffic is not routed through the egress proxy, and the sandbox has no
capabilities to filter its own traffic. Without host rules it could reach,
through the bridge gateway, services on the Docker host, the cloud metadata
endpoint (`169.254.169.254`) and private networks routed from the host.

The worker therefore installs host firewall rules before it starts the first
sandbox (`WORKER_AGENT_SANDBOX_FIREWALL`, on by default). It runs a one-shot
container of the sandbox image on the host network with `NET_ADMIN`, which:

- creates the `OASM-AGENT-SANDBOX` chain dropping new connections to private,
  loopback, link-local, carrier-grade NAT, multicast and reserved ranges
  (IPv4, and IPv6 where the host has it);
- jumps to it from `DOCKER-USER` for traffic from the sandbox bridge
  (`oasm-agent0`, named when the worker creates the network; an older network
  keeps `br-` plus the first 12 characters of its id);
- drops new connections from the sandbox bridge to the host itself (`INPUT`).
  Docker's embedded DNS answers inside each container, so DNS keeps working.

The rules use the iptables backend that holds Docker's `DOCKER-USER` chain and
are re-applied, idempotently, each time the worker starts. A sandbox is refused
while they cannot be installed: no `iptables` in the sandbox image (the worker
image has it), no `DOCKER-USER` chain (rootless Docker, the nftables firewall
backend), or the network fell back to the default bridge. The error names the
cause.

Set `WORKER_AGENT_SANDBOX_FIREWALL=false` only when the host firewall is
managed another way, with rules equivalent to these.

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
worker. A connector outside the egress proxy on a shared worker also gets no
outside DNS (its DNS server is an address nobody answers), so a name it finds
while running does not resolve: only its checked target, through
`/etc/hosts`, and container names on its networks do.
