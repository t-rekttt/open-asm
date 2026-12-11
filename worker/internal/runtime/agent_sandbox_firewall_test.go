package runtime

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

type fakeHelperAPI struct {
	cfg     *container.Config
	hc      *container.HostConfig
	exit    int64
	removed bool
}

func (f *fakeHelperAPI) ContainerCreate(_ context.Context, o client.ContainerCreateOptions) (client.ContainerCreateResult, error) {
	f.cfg, f.hc = o.Config, o.HostConfig
	return client.ContainerCreateResult{ID: "helper"}, nil
}

func (f *fakeHelperAPI) ContainerStart(context.Context, string, client.ContainerStartOptions) (client.ContainerStartResult, error) {
	return client.ContainerStartResult{}, nil
}

func (f *fakeHelperAPI) ContainerWait(context.Context, string, client.ContainerWaitOptions) client.ContainerWaitResult {
	st := make(chan container.WaitResponse, 1)
	st <- container.WaitResponse{StatusCode: f.exit}
	return client.ContainerWaitResult{Result: st, Error: make(chan error)}
}

func (f *fakeHelperAPI) ContainerLogs(context.Context, string, client.ContainerLogsOptions) (client.ContainerLogsResult, error) {
	return io.NopCloser(strings.NewReader("\x01\x00\x00\x00\x00\x00\x00\x1cno iptables with a DOCKER-USER chain\n")), nil
}

func (f *fakeHelperAPI) ContainerRemove(context.Context, string, client.ContainerRemoveOptions) (client.ContainerRemoveResult, error) {
	f.removed = true
	return client.ContainerRemoveResult{}, nil
}

func TestApplySandboxFirewallRunsPrivilegedHostHelper(t *testing.T) {
	api := &fakeHelperAPI{}
	if err := applySandboxFirewall(context.Background(), api, "oasm/oasm-worker:1", "oasm-agent0"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if api.hc.NetworkMode != "host" || !strings.Contains(strings.Join(api.hc.CapAdd, ","), "NET_ADMIN") {
		t.Fatalf("helper host config = %+v, want host network with NET_ADMIN", api.hc)
	}
	if api.cfg.Image != "oasm/oasm-worker:1" || api.cfg.User != "0" || !strings.Contains(api.cfg.Cmd[0], "IF=oasm-agent0") {
		t.Fatalf("helper config = %+v", api.cfg)
	}
	if !api.removed {
		t.Fatal("helper container left behind")
	}
}

func TestApplySandboxFirewallReportsHelperFailure(t *testing.T) {
	api := &fakeHelperAPI{exit: 3}
	err := applySandboxFirewall(context.Background(), api, "img", "oasm-agent0")
	if err == nil || !strings.Contains(err.Error(), "no iptables with a DOCKER-USER chain") {
		t.Fatalf("err = %v, want the helper's output", err)
	}
	if !api.removed {
		t.Fatal("helper container left behind")
	}
	if err := applySandboxFirewall(context.Background(), api, "img", ""); err == nil {
		t.Fatal("an unknown interface must fail")
	}
}

func TestSandboxFirewallRetriesUntilApplied(t *testing.T) {
	calls := 0
	f := &sandboxFirewall{apply: func(context.Context) error {
		calls++
		if calls == 1 {
			return errors.New("engine busy")
		}
		return nil
	}}
	if f.ensure(context.Background()) == nil {
		t.Fatal("first apply failed but ensure passed")
	}
	for i := 0; i < 3; i++ {
		if err := f.ensure(context.Background()); err != nil {
			t.Fatalf("ensure: %v", err)
		}
	}
	if calls != 2 {
		t.Fatalf("apply ran %d times, want 2 (once failed, once applied)", calls)
	}
}

// The script runs against a fake iptables that records its calls: it must
// pick the backend holding DOCKER-USER, block the private ranges on the
// sandbox bridge only, and be idempotent.
func TestSandboxFirewallScript(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	logFile := filepath.Join(dir, "calls")
	fake := `#!/bin/sh
echo "$(basename "$0") $*" >> ` + logFile + `
case "$*" in
  "-n -L DOCKER-USER") case "$(basename "$0")" in *-legacy) exit 0;; esac; exit 1;;
  -C*) exit 1;;
esac
exit 0
`
	for _, name := range []string{"iptables-nft", "iptables-legacy", "ip6tables-legacy"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(fake), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(sh, "-c", sandboxFirewallScript("oasm-agent0"))
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("script: %v\n%s", err, out)
	}
	raw, _ := os.ReadFile(logFile)
	calls := string(raw)
	for _, want := range []string{
		"iptables-legacy -A OASM-AGENT-SANDBOX -d 169.254.0.0/16 -j DROP",
		"iptables-legacy -A OASM-AGENT-SANDBOX -d 10.0.0.0/8 -j DROP",
		"iptables-legacy -I DOCKER-USER -i oasm-agent0 -j OASM-AGENT-SANDBOX",
		"iptables-legacy -I INPUT -i oasm-agent0 -m conntrack --ctstate NEW -j DROP",
		"ip6tables-legacy -A OASM-AGENT-SANDBOX -d fc00::/7 -j DROP",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in:\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "iptables-nft -A") {
		t.Errorf("rules written to the backend without DOCKER-USER:\n%s", calls)
	}
}
