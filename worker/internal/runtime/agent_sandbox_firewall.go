package runtime

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

// The agent sandbox bridge gets a fixed interface name, so firewall rules can
// name it before any sandbox exists.
const (
	agentSandboxBridge     = "oasm-agent0"
	bridgeNameOption       = "com.docker.network.bridge.name"
	agentSandboxFirewallCh = "OASM-AGENT-SANDBOX"
	firewallHelperTimeout  = 60 * time.Second
	firewallHelperLabel    = "oasm.agent_sandbox_firewall"
)

// sandboxBlockedV4 and sandboxBlockedV6 are the destinations a sandbox may not
// reach through the bridge: the worker host's networks, other tenants'
// services and the cloud metadata endpoint. The internet stays reachable.
var (
	sandboxBlockedV4 = []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
	}
	sandboxBlockedV6 = []string{"::1/128", "fc00::/7", "fe80::/10", "ff00::/8"}
)

// sandboxBridgeInterface is the host interface of the sandbox network: the
// bridge name set at create, else Docker's br-<first 12 of the id>.
func sandboxBridgeInterface(n network.Inspect) string {
	if name := n.Options[bridgeNameOption]; name != "" {
		return name
	}
	if len(n.ID) >= 12 {
		return "br-" + n.ID[:12]
	}
	return ""
}

// sandboxFirewallScript installs the rules for iface, idempotently. It uses
// whichever iptables backend holds Docker's DOCKER-USER chain, so the rules
// land in the tables Docker's own forwarding goes through. Traffic from the
// bridge to the host itself (INPUT) is dropped too; Docker's embedded DNS
// answers inside the container's namespace, so DNS keeps working.
func sandboxFirewallScript(iface string) string {
	var b strings.Builder
	b.WriteString("set -e\n")
	b.WriteString("IPT=\nfor c in iptables-nft iptables-legacy iptables; do\n")
	b.WriteString("  if command -v $c >/dev/null 2>&1 && $c -n -L DOCKER-USER >/dev/null 2>&1; then IPT=$c; break; fi\ndone\n")
	b.WriteString("[ -n \"$IPT\" ] || { echo 'no iptables with a DOCKER-USER chain'; exit 3; }\n")
	b.WriteString("IP6T=$(echo $IPT | sed 's/iptables/ip6tables/')\n")
	fmt.Fprintf(&b, "CH=%s\nIF=%s\n", agentSandboxFirewallCh, iface)
	b.WriteString("apply() {\n  T=$1; shift\n")
	b.WriteString("  $T -N $CH 2>/dev/null || $T -F $CH\n")
	b.WriteString("  $T -A $CH -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN\n")
	b.WriteString("  for net in \"$@\"; do $T -A $CH -d $net -j DROP; done\n")
	b.WriteString("  $T -C DOCKER-USER -i $IF -j $CH 2>/dev/null || $T -I DOCKER-USER -i $IF -j $CH\n")
	b.WriteString("  $T -C INPUT -i $IF -m conntrack --ctstate NEW -j DROP 2>/dev/null || $T -I INPUT -i $IF -m conntrack --ctstate NEW -j DROP\n")
	b.WriteString("}\n")
	fmt.Fprintf(&b, "apply $IPT %s\n", strings.Join(sandboxBlockedV4, " "))
	// IPv6 is best effort: a host without it has no ip6tables DOCKER-USER.
	fmt.Fprintf(&b, "if command -v $IP6T >/dev/null 2>&1 && $IP6T -n -L DOCKER-USER >/dev/null 2>&1; then apply $IP6T %s; fi\n", strings.Join(sandboxBlockedV6, " "))
	b.WriteString("echo ok\n")
	return b.String()
}

type firewallHelperAPI interface {
	ContainerCreate(ctx context.Context, options client.ContainerCreateOptions) (client.ContainerCreateResult, error)
	ContainerStart(ctx context.Context, containerID string, options client.ContainerStartOptions) (client.ContainerStartResult, error)
	ContainerWait(ctx context.Context, containerID string, options client.ContainerWaitOptions) client.ContainerWaitResult
	ContainerLogs(ctx context.Context, containerID string, options client.ContainerLogsOptions) (client.ContainerLogsResult, error)
	ContainerRemove(ctx context.Context, containerID string, options client.ContainerRemoveOptions) (client.ContainerRemoveResult, error)
}

// applySandboxFirewall runs sandboxFirewallScript in a one-shot container of
// image on the host network with NET_ADMIN, the only way a containerized
// worker reaches the host's firewall. The image needs iptables (the worker
// image has it).
func applySandboxFirewall(ctx context.Context, api firewallHelperAPI, image, iface string) error {
	if iface == "" {
		return fmt.Errorf("sandbox bridge interface unknown")
	}
	ctx, cancel := context.WithTimeout(ctx, firewallHelperTimeout)
	defer cancel()
	cfg := &container.Config{
		Image:      image,
		User:       "0",
		Entrypoint: []string{"sh", "-c"},
		Cmd:        []string{sandboxFirewallScript(iface)},
		Labels:     map[string]string{firewallHelperLabel: "true"},
	}
	hc := &container.HostConfig{
		NetworkMode: "host",
		CapAdd:      []string{"NET_ADMIN", "NET_RAW"},
	}
	resp, err := api.ContainerCreate(ctx, client.ContainerCreateOptions{Config: cfg, HostConfig: hc})
	if err != nil {
		return fmt.Errorf("firewall helper create: %w", err)
	}
	defer func() {
		_, _ = api.ContainerRemove(context.Background(), resp.ID, client.ContainerRemoveOptions{Force: true})
	}()
	if _, err := api.ContainerStart(ctx, resp.ID, client.ContainerStartOptions{}); err != nil {
		return fmt.Errorf("firewall helper start: %w", err)
	}
	wait := api.ContainerWait(ctx, resp.ID, client.ContainerWaitOptions{Condition: container.WaitConditionNotRunning})
	var code int64
	select {
	case st := <-wait.Result:
		code = st.StatusCode
	case err := <-wait.Error:
		return fmt.Errorf("firewall helper wait: %w", err)
	case <-ctx.Done():
		return fmt.Errorf("firewall helper: %w", ctx.Err())
	}
	if code != 0 {
		return fmt.Errorf("firewall helper exited %d: %s", code, helperOutput(ctx, api, resp.ID))
	}
	return nil
}

func helperOutput(ctx context.Context, api firewallHelperAPI, id string) string {
	r, err := api.ContainerLogs(ctx, id, client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true, Tail: "5"})
	if err != nil {
		return "(no output)"
	}
	defer r.Close()
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, io.LimitReader(r, 2048))
	// The stream is multiplexed: keep the printable text.
	out := strings.Map(func(r rune) rune {
		if r == '\n' || (r >= ' ' && r < 0x7f) {
			return r
		}
		return -1
	}, buf.String())
	return strings.TrimSpace(out)
}

// sandboxFirewall applies the rules once per worker process; a failure is
// retried on the next sandbox, so a transient engine error does not disable
// sandboxes until restart.
type sandboxFirewall struct {
	mu    sync.Mutex
	done  bool
	apply func(ctx context.Context) error
}

func (f *sandboxFirewall) ensure(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.done {
		return nil
	}
	if err := f.apply(ctx); err != nil {
		return err
	}
	f.done = true
	return nil
}
