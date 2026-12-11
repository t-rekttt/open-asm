package runtime

import (
	"context"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/client"
)

// agentSandboxNetwork is the bridge network agent sandboxes join instead of
// Docker's default bridge. Inter-container traffic is off on it, so one
// session's sandbox (another tenant's, on a shared worker) cannot reach
// another sandbox, and sandboxes do not share a segment with connector
// containers on the default bridge. The host, private networks and the cloud
// metadata address are blocked by the firewall rules the worker installs
// (agent_sandbox_firewall.go).
const (
	agentSandboxNetwork = "oasm-agent-sandbox"
	bridgeICCOption     = "com.docker.network.bridge.enable_icc"
)

type sandboxNetworkAPI interface {
	NetworkInspect(ctx context.Context, networkID string, options client.NetworkInspectOptions) (client.NetworkInspectResult, error)
	NetworkCreate(ctx context.Context, name string, options client.NetworkCreateOptions) (client.NetworkCreateResult, error)
}

// ensureAgentSandboxNetwork returns the network sandboxes should join, and
// its host bridge interface: the isolated agentSandboxNetwork, created if
// missing, or the default bridge (no interface) when it cannot be set up
// (logged, so sandboxes keep working where no firewall is required).
func ensureAgentSandboxNetwork(ctx context.Context, api sandboxNetworkAPI, logf func(string, ...any)) (string, string) {
	res, err := api.NetworkInspect(ctx, agentSandboxNetwork, client.NetworkInspectOptions{})
	if err == nil {
		n := res.Network
		if n.Options[bridgeICCOption] != "false" {
			logf("agent sandbox: network %s lets containers reach each other (%s is not false); recreate it or remove it so the worker creates it", agentSandboxNetwork, bridgeICCOption)
		}
		return agentSandboxNetwork, sandboxBridgeInterface(n)
	}
	if !cerrdefs.IsNotFound(err) {
		logf("agent sandbox: inspect network %s: %v; using the default bridge", agentSandboxNetwork, err)
		return "bridge", ""
	}
	_, err = api.NetworkCreate(ctx, agentSandboxNetwork, client.NetworkCreateOptions{
		Driver: "bridge",
		Options: map[string]string{
			bridgeICCOption:  "false",
			bridgeNameOption: agentSandboxBridge,
		},
		Labels: map[string]string{AgentSandboxLabel: "true"},
	})
	if err != nil && !cerrdefs.IsConflict(err) {
		logf("agent sandbox: create network %s: %v; using the default bridge", agentSandboxNetwork, err)
		return "bridge", ""
	}
	// Created here or by a sibling worker: read its interface back.
	res, err = api.NetworkInspect(ctx, agentSandboxNetwork, client.NetworkInspectOptions{})
	if err != nil {
		return agentSandboxNetwork, agentSandboxBridge
	}
	return agentSandboxNetwork, sandboxBridgeInterface(res.Network)
}
