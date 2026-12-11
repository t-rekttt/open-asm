package worker

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"oasm-worker/internal/egress"
	"oasm-worker/internal/egress/netrules"
)

// directTargetsPublicOnly keeps tools that run outside the egress proxy (the
// built-in host tools and connectors with manifest egress: direct) on public
// targets. Set on a shared worker (agent sandbox on), whose network holds
// other tenants' services and the cloud metadata endpoint; a self-hosted
// worker scans its own private ranges on purpose and leaves it off.
var directTargetsPublicOnly bool

// directTargetsAllow lists the non-public addresses an operator still lets
// these tools reach (WORKER_EGRESS_ALLOW, shared with the egress proxy).
var directTargetsAllow []netip.Prefix

// connectorsProxied is set once the egress proxy listens: connector
// containers then reach the network only through it, except those with
// manifest egress: direct. Until then (proxy off or failed) every connector
// runs direct.
var connectorsProxied atomic.Bool

// connectorBypassesProxy reports whether a connector run reaches the network
// without the egress proxy vetting its addresses.
func connectorBypassesProxy(directEgress bool) bool {
	return directEgress || !connectorsProxied.Load()
}

// targetLookupTimeout bounds the DNS lookup a target check makes.
const targetLookupTimeout = 10 * time.Second

// lookupTargetHost resolves a target name; swapped out in tests.
var lookupTargetHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// nonPublicRanges are the ranges a target range may not overlap. A single
// address is judged by egress.IsPublicAddr; a CIDR needs prefixes to test
// against.
var nonPublicRanges = append([]netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}, netrules.NonPublicPrefixes...)

// targetHost reduces a target value (a host, host:port, IP, CIDR or URL) to
// the host or range it names.
func targetHost(value string) string {
	v := strings.TrimSpace(value)
	if strings.Contains(v, "://") {
		if u, err := url.Parse(v); err == nil {
			return u.Hostname()
		}
	}
	if host, _, err := net.SplitHostPort(v); err == nil {
		return host
	}
	if i := strings.IndexAny(v, "/?#"); i > 0 {
		// A CIDR keeps its suffix; a "host/path" drops the path.
		if _, err := netip.ParsePrefix(v); err == nil {
			return v
		}
		v = v[:i]
	}
	return strings.Trim(v, "[]")
}

// allowedDirectAddr reports whether a tool outside the proxy may reach ip.
func allowedDirectAddr(ip netip.Addr) bool {
	if egress.IsPublicAddr(ip) {
		return true
	}
	ip = ip.Unmap()
	for _, p := range directTargetsAllow {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// allowedDirectRange reports whether every address of p may be reached.
func allowedDirectRange(p netip.Prefix) bool {
	p = p.Masked()
	for _, a := range directTargetsAllow {
		if a.Bits() <= p.Bits() && a.Contains(p.Addr()) {
			return true
		}
	}
	for _, n := range nonPublicRanges {
		if n.Overlaps(p) {
			return false
		}
	}
	return allowedDirectAddr(p.Addr())
}

// vetDirectTarget returns why a target may not be scanned from this worker,
// or "" when it may. A name is resolved and judged by every address it
// returns. A name that does not resolve passes: the tool cannot reach it
// either. The tool resolves the name again, so a name that changes its
// answer between the two lookups is not caught here; the operator firewall
// described in docs/worker/agent-sandbox-network.md covers that.
func vetDirectTarget(ctx context.Context, value string) string {
	host := targetHost(value)
	if host == "" {
		return ""
	}
	if p, err := netip.ParsePrefix(host); err == nil {
		if !allowedDirectRange(p) {
			return fmt.Sprintf("target %s includes non-public addresses, which this shared worker does not scan", host)
		}
		return ""
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !allowedDirectAddr(ip) {
			return fmt.Sprintf("target %s is a non-public address, which this shared worker does not scan", host)
		}
		return ""
	}
	name := strings.TrimSuffix(strings.ToLower(host), ".")
	for _, m := range netrules.MetadataHosts {
		if name == m {
			return fmt.Sprintf("target %s is a cloud metadata name, which this shared worker does not scan", host)
		}
	}
	if name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return fmt.Sprintf("target %s is a loopback name, which this shared worker does not scan", host)
	}
	lookupCtx, cancel := context.WithTimeout(ctx, targetLookupTimeout)
	defer cancel()
	addrs, err := lookupTargetHost(lookupCtx, name)
	if err != nil {
		return ""
	}
	for _, ip := range addrs {
		if !allowedDirectAddr(ip) {
			return fmt.Sprintf("target %s resolves to the non-public address %s, which this shared worker does not scan", host, ip)
		}
	}
	return ""
}

// vetDirectTargets checks each value with vetDirectTarget when the worker is
// shared, and returns the first refusal.
func vetDirectTargets(ctx context.Context, values ...string) string {
	if !directTargetsPublicOnly {
		return ""
	}
	for _, v := range values {
		if msg := vetDirectTarget(ctx, v); msg != "" {
			return msg
		}
	}
	return ""
}

// jobDirectTargets lists the targets of a job whose tool runs outside the
// egress proxy: a built-in host command (screenshots have their own proxy)
// or a connector with manifest egress: direct. Proxied connectors return
// nothing, since the egress proxy already vets every address they dial.
func jobDirectTargets(asset string, image string, directEgress bool, command string, inputs map[string]any) []string {
	if image != "" && !connectorBypassesProxy(directEgress) {
		return nil
	}
	if image == "" && strings.HasPrefix(command, "screenshot ") {
		return nil
	}
	targets := []string{}
	if asset != "" {
		targets = append(targets, asset)
	}
	if t, ok := inputs["target"].(string); ok && t != "" && t != asset {
		targets = append(targets, t)
	}
	return targets
}
