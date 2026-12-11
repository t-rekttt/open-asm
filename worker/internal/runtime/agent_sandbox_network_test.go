package runtime

import (
	"context"
	"errors"
	"testing"

	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/errdefs"
)

type fakeNetworkAPI struct {
	existing  *network.Inspect
	inspectEr error
	createEr  error
	created   *network.CreateOptions
}

func (f *fakeNetworkAPI) NetworkInspect(context.Context, string, network.InspectOptions) (network.Inspect, error) {
	if f.existing != nil {
		return *f.existing, nil
	}
	if f.inspectEr != nil {
		return network.Inspect{}, f.inspectEr
	}
	return network.Inspect{}, errdefs.NotFound(errors.New("no such network"))
}

func (f *fakeNetworkAPI) NetworkCreate(_ context.Context, _ string, o network.CreateOptions) (network.CreateResponse, error) {
	f.created = &o
	return network.CreateResponse{}, f.createEr
}

func nopLog(string, ...any) {}

func TestEnsureAgentSandboxNetworkCreatesIsolatedBridge(t *testing.T) {
	api := &fakeNetworkAPI{}
	got, iface := ensureAgentSandboxNetwork(context.Background(), api, nopLog)
	if got != agentSandboxNetwork || iface != agentSandboxBridge {
		t.Fatalf("network = %q, interface = %q", got, iface)
	}
	if api.created == nil || api.created.Options[bridgeICCOption] != "false" || api.created.Driver != "bridge" {
		t.Fatalf("expected a bridge with ICC off, got %+v", api.created)
	}
	if api.created.Options[bridgeNameOption] != agentSandboxBridge {
		t.Fatalf("expected the fixed bridge name, got %+v", api.created.Options)
	}
}

func TestEnsureAgentSandboxNetworkReusesExisting(t *testing.T) {
	api := &fakeNetworkAPI{existing: &network.Inspect{ID: "0123456789abcdef", Options: map[string]string{bridgeICCOption: "false"}}}
	got, iface := ensureAgentSandboxNetwork(context.Background(), api, nopLog)
	if got != agentSandboxNetwork || iface != "br-0123456789ab" {
		t.Fatalf("network = %q, interface = %q", got, iface)
	}
	if api.created != nil {
		t.Fatal("must not create a network that exists")
	}
}

func TestEnsureAgentSandboxNetworkFallsBackToBridge(t *testing.T) {
	api := &fakeNetworkAPI{createEr: errors.New("permission denied")}
	if got, iface := ensureAgentSandboxNetwork(context.Background(), api, nopLog); got != "bridge" || iface != "" {
		t.Fatalf("network = %q, interface = %q, want bridge and none", got, iface)
	}
}

func TestBuildAgentSandboxConfigUsesSpecNetwork(t *testing.T) {
	spec := sandboxSpec()
	_, hc := BuildAgentSandboxConfig(spec)
	if hc.NetworkMode != "bridge" {
		t.Fatalf("default NetworkMode = %q", hc.NetworkMode)
	}
	spec.Network = agentSandboxNetwork
	_, hc = BuildAgentSandboxConfig(spec)
	if string(hc.NetworkMode) != agentSandboxNetwork {
		t.Fatalf("NetworkMode = %q", hc.NetworkMode)
	}
}
