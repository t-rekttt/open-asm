package runtime

import (
	"context"

	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/errdefs"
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
	NetworkInspect(ctx context.Context, networkID string, options network.InspectOptions) (network.Inspect, error)
	NetworkCreate(ctx context.Context, name string, options network.CreateOptions) (network.CreateResponse, error)
}

// ensureAgentSandboxNetwork returns the network sandboxes should join, and
// its host bridge interface: the isolated agentSandboxNetwork, created if
// missing, or the default bridge (no interface) when it cannot be set up
// (logged, so sandboxes keep working where no firewall is required).
func ensureAgentSandboxNetwork(ctx context.Context, api sandboxNetworkAPI, logf func(string, ...any)) (string, string) {
	n, err := api.NetworkInspect(ctx, agentSandboxNetwork, network.InspectOptions{})
	if err == nil {
		if n.Options[bridgeICCOption] != "false" {
			logf("agent sandbox: network %s lets containers reach each other (%s is not false); recreate it or remove it so the worker creates it", agentSandboxNetwork, bridgeICCOption)
		}
		return agentSandboxNetwork, sandboxBridgeInterface(n)
	}
	if !errdefs.IsNotFound(err) {
		logf("agent sandbox: inspect network %s: %v; using the default bridge", agentSandboxNetwork, err)
		return "bridge", ""
	}
	_, err = api.NetworkCreate(ctx, agentSandboxNetwork, network.CreateOptions{
		Driver: "bridge",
		Options: map[string]string{
			bridgeICCOption:  "false",
			bridgeNameOption: agentSandboxBridge,
		},
		Labels: map[string]string{AgentSandboxLabel: "true"},
	})
	if err != nil && !errdefs.IsConflict(err) {
		logf("agent sandbox: create network %s: %v; using the default bridge", agentSandboxNetwork, err)
		return "bridge", ""
	}
	// Created here or by a sibling worker: read its interface back.
	n, err = api.NetworkInspect(ctx, agentSandboxNetwork, network.InspectOptions{})
	if err != nil {
		return agentSandboxNetwork, agentSandboxBridge
	}
	return agentSandboxNetwork, sandboxBridgeInterface(n)
}
