package runtime

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

// Integration tests against a real Docker engine. They change the host's
// iptables rules, so they run only when OASM_DOCKER_IT=1, on a disposable
// host. OASM_DOCKER_IT_IMAGE must name an image with iptables, getent and nc
// whose default command keeps running (e.g. `sleep infinity`).
// OASM_DOCKER_IT_PRIVATE is a private host:port outside Docker that the host
// routes to and that accepts TCP (e.g. a listener in a network namespace on a
// veth pair), the kind of address a sandbox must not reach.
// OASM_DOCKER_IT_FIREWALL_IMAGE, when set, is the image the firewall helper
// runs (the worker image, to check it carries iptables); default the above.

func dockerIT(t *testing.T) (*client.Client, string) {
	t.Helper()
	if os.Getenv("OASM_DOCKER_IT") != "1" {
		t.Skip("set OASM_DOCKER_IT=1 to run against a real Docker engine")
	}
	img := os.Getenv("OASM_DOCKER_IT_IMAGE")
	if img == "" {
		t.Fatal("OASM_DOCKER_IT_IMAGE is required")
	}
	cli, err := client.New(client.FromEnv)
	if err != nil {
		t.Fatal(err)
	}
	return cli, img
}

func itRun(t *testing.T, cli *client.Client, img, name string, hc *container.HostConfig, cmd ...string) string {
	t.Helper()
	ctx := context.Background()
	_, _ = cli.ContainerRemove(ctx, name, client.ContainerRemoveOptions{Force: true})
	resp, err := cli.ContainerCreate(ctx, client.ContainerCreateOptions{Config: &container.Config{Image: img, Cmd: cmd}, HostConfig: hc, Name: name})
	if err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	t.Cleanup(func() {
		_, _ = cli.ContainerRemove(context.Background(), resp.ID, client.ContainerRemoveOptions{Force: true})
	})
	if _, err := cli.ContainerStart(ctx, resp.ID, client.ContainerStartOptions{}); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	return resp.ID
}

// itExec runs cmd in the container and returns its exit code and output.
func itExec(t *testing.T, cli *client.Client, id string, cmd ...string) (int, string) {
	t.Helper()
	ctx := context.Background()
	ex, err := cli.ExecCreate(ctx, id, client.ExecCreateOptions{Cmd: cmd, AttachStdout: true, AttachStderr: true})
	if err != nil {
		t.Fatalf("exec create: %v", err)
	}
	att, err := cli.ExecAttach(ctx, ex.ID, client.ExecAttachOptions{})
	if err != nil {
		t.Fatalf("exec attach: %v", err)
	}
	var out bytes.Buffer
	_, _ = stdcopy.StdCopy(&out, &out, att.Reader)
	att.Close()
	in, err := cli.ExecInspect(ctx, ex.ID, client.ExecInspectOptions{})
	if err != nil {
		t.Fatalf("exec inspect: %v", err)
	}
	return in.ExitCode, strings.TrimSpace(out.String())
}

func itContainerIP(t *testing.T, cli *client.Client, id, net string) string {
	t.Helper()
	res, err := cli.ContainerInspect(context.Background(), id, client.ContainerInspectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return res.Container.NetworkSettings.Networks[net].IPAddress.String()
}

// The sandbox firewall, installed by the real helper container, stops a
// sandbox from reaching a container on a private network and the host, while
// a container on another network still can (control).
func TestDockerITAgentSandboxFirewall(t *testing.T) {
	cli, img := dockerIT(t)
	ctx := context.Background()
	_, _ = cli.NetworkRemove(ctx, agentSandboxNetwork, client.NetworkRemoveOptions{})
	netName, iface := ensureAgentSandboxNetwork(ctx, cli, t.Logf)
	if netName != agentSandboxNetwork || iface != agentSandboxBridge {
		t.Fatalf("network = %q, interface = %q", netName, iface)
	}
	t.Cleanup(func() {
		_, _ = cli.NetworkRemove(context.Background(), agentSandboxNetwork, client.NetworkRemoveOptions{})
	})

	private := os.Getenv("OASM_DOCKER_IT_PRIVATE")
	if private == "" {
		t.Fatal("OASM_DOCKER_IT_PRIVATE is required")
	}
	privHost, privPort, err := net.SplitHostPort(private)
	if err != nil {
		t.Fatal(err)
	}

	sandbox := itRun(t, cli, img, "oasm-it-sandbox", &container.HostConfig{NetworkMode: container.NetworkMode(agentSandboxNetwork)})
	probe := func() int {
		code, _ := itExec(t, cli, sandbox, "nc", "-z", "-w", "2", privHost, privPort)
		return code
	}
	if probe() != 0 {
		t.Fatal("control: the sandbox cannot reach the private host before the firewall")
	}

	fwImg := os.Getenv("OASM_DOCKER_IT_FIREWALL_IMAGE")
	if fwImg == "" {
		fwImg = img
	}
	if err = applySandboxFirewall(ctx, cli, fwImg, iface); err != nil {
		t.Fatalf("apply firewall: %v", err)
	}
	t.Cleanup(func() {
		for _, args := range [][]string{
			{"-D", "DOCKER-USER", "-i", iface, "-j", agentSandboxFirewallCh},
			{"-D", "INPUT", "-i", iface, "-m", "conntrack", "--ctstate", "NEW", "-j", "DROP"},
			{"-F", agentSandboxFirewallCh},
			{"-X", agentSandboxFirewallCh},
		} {
			_ = exec.Command("iptables", args...).Run()
		}
	})
	// Applying twice must not duplicate the jump rules.
	if err := applySandboxFirewall(ctx, cli, fwImg, iface); err != nil {
		t.Fatalf("re-apply firewall: %v", err)
	}
	rules, _ := exec.Command("iptables", "-S", "DOCKER-USER").CombinedOutput()
	if n := strings.Count(string(rules), "-j "+agentSandboxFirewallCh); n != 1 {
		t.Fatalf("DOCKER-USER has %d jumps to the sandbox chain, want 1:\n%s", n, rules)
	}

	if probe() == 0 {
		t.Fatal("the sandbox still reaches a private address with the firewall installed")
	}
	// The host itself, through the sandbox bridge's gateway.
	ln, err := net.Listen("tcp", ":18081")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	nr, err := cli.NetworkInspect(ctx, agentSandboxNetwork, client.NetworkInspectOptions{})
	n := nr.Network
	if err != nil || len(n.IPAM.Config) == 0 {
		t.Fatalf("inspect sandbox network: %v", err)
	}
	gw := n.IPAM.Config[0].Gateway.String()
	if code, _ := itExec(t, cli, sandbox, "nc", "-z", "-w", "2", gw, "18081"); code == 0 {
		t.Fatalf("the sandbox still reaches the host at %s", gw)
	}
	// Control: another network is not affected.
	other := itRun(t, cli, img, "oasm-it-other", &container.HostConfig{})
	if code, _ := itExec(t, cli, other, "nc", "-z", "-w", "2", privHost, privPort); code != 0 {
		t.Fatal("the firewall also blocked a container outside the sandbox network")
	}
}

// itDNSServer answers every A query for probe.test with 93.184.215.99, so a
// container whose DNS reaches it resolves the name.
func itDNSServer(t *testing.T, addr string) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", addr)
	if err != nil {
		t.Fatalf("dns listen %s: %v", addr, err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			if n < 12 {
				continue
			}
			end := 12
			for end < n && q[end] != 0 {
				end += int(q[end]) + 1
			}
			end += 5 // zero label, qtype, qclass
			if end > n {
				continue
			}
			qtype := binary.BigEndian.Uint16(q[end-4 : end-2])
			resp := append([]byte{}, q[:end]...)
			resp[2], resp[3] = 0x81, 0x80
			resp[6], resp[7], resp[8], resp[9], resp[10], resp[11] = 0, 0, 0, 0, 0, 0
			if qtype == 1 {
				resp[7] = 1
				resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 215, 99)
			}
			_, _ = pc.WriteTo(resp, from)
		}
	}()
}

// A NoExternalDNS container made by the real Create resolves its pinned
// ExtraHosts entry and container names, but no name through outside DNS,
// even where a DNS server would answer (control).
func TestDockerITNoExternalDNS(t *testing.T) {
	cli, img := dockerIT(t)
	ctx := context.Background()
	itDNSServer(t, "172.17.0.1:53")

	const netName = "oasm-it-connectors"
	_, _ = cli.NetworkRemove(ctx, netName, client.NetworkRemoveOptions{})
	if _, err := cli.NetworkCreate(ctx, netName, client.NetworkCreateOptions{Driver: "bridge"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = cli.NetworkRemove(context.Background(), netName, client.NetworkRemoveOptions{}) })
	itRun(t, cli, img, "oasm-it-peer", &container.HostConfig{NetworkMode: netName})

	for _, network := range []string{"", netName} {
		// Control: a container with an answering DNS server resolves it.
		ctl := itRun(t, cli, img, "oasm-it-control"+strings.ReplaceAll(network, "oasm-it", ""), &container.HostConfig{
			DNS: []netip.Addr{netip.MustParseAddr("172.17.0.1")}, NetworkMode: container.NetworkMode(network),
		})
		if code, out := itExec(t, cli, ctl, "getent", "hosts", "probe.test"); code != 0 || !strings.Contains(out, "93.184.215.99") {
			t.Fatalf("control on %q: probe.test = %q (exit %d), want 93.184.215.99", network, out, code)
		}

		rt := NewDockerRuntimeWithClient(cli, "127.0.0.1:26276", "token")
		rt.connectorNetwork = network
		h, err := rt.Create(ctx, JobSpec{
			Tool:          "it",
			Image:         img,
			JobID:         "it",
			DirectEgress:  true,
			ExtraHosts:    []string{"pinned.test:93.184.215.14"},
			NoExternalDNS: true,
		}, RuntimeOpts{})
		if err != nil {
			t.Fatalf("Create on %q: %v", network, err)
		}
		t.Cleanup(func() {
			_, _ = cli.ContainerRemove(context.Background(), h.ID, client.ContainerRemoveOptions{Force: true})
		})

		if code, out := itExec(t, cli, h.ID, "getent", "hosts", "pinned.test"); code != 0 || !strings.Contains(out, "93.184.215.14") {
			t.Fatalf("on %q: pinned.test = %q (exit %d), want the pinned address", network, out, code)
		}
		start := time.Now()
		if code, out := itExec(t, cli, h.ID, "getent", "hosts", "probe.test"); code == 0 {
			t.Fatalf("on %q: probe.test resolved to %q through outside DNS", network, out)
		}
		if took := time.Since(start); took > 15*time.Second {
			t.Errorf("on %q: a refused lookup took %s", network, took)
		}
		if network != "" {
			if code, out := itExec(t, cli, h.ID, "getent", "hosts", "oasm-it-peer"); code != 0 {
				t.Fatalf("on %q: container name lookup failed: %q", network, out)
			}
		}
	}
}
