package worker

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func withSharedWorker(t *testing.T, lookup map[string][]string) {
	t.Helper()
	oldOnly, oldAllow, oldLookup := directTargetsPublicOnly, directTargetsAllow, lookupTargetHost
	oldProxied := connectorsProxied.Load()
	t.Cleanup(func() {
		directTargetsPublicOnly, directTargetsAllow, lookupTargetHost = oldOnly, oldAllow, oldLookup
		connectorsProxied.Store(oldProxied)
	})
	directTargetsPublicOnly = true
	directTargetsAllow = nil
	connectorsProxied.Store(true)
	lookupTargetHost = func(_ context.Context, host string) ([]netip.Addr, error) {
		ips, ok := lookup[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		var out []netip.Addr
		for _, ip := range ips {
			out = append(out, netip.MustParseAddr(ip))
		}
		return out, nil
	}
}

func TestVetDirectTargetsRefusesLocalTargets(t *testing.T) {
	withSharedWorker(t, map[string][]string{
		"example.com":      {"93.184.215.14"},
		"internal.example": {"93.184.215.14", "10.1.2.3"},
		"rebind.example":   {"169.254.169.254"},
	})
	refused := []string{
		"10.0.0.5",
		"127.0.0.1:8080",
		"[::1]:443",
		"169.254.169.254",
		"http://169.254.169.254/latest/meta-data",
		"192.168.1.0/24",
		"0.0.0.0/0",
		"100.64.0.1",
		"::ffff:10.0.0.1",
		"fd00::1",
		"localhost",
		"api.localhost",
		"metadata.google.internal",
		"internal.example",
		"https://rebind.example:8443/x",
	}
	for _, target := range refused {
		if msg, _ := vetDirectTargets(context.Background(), target); msg == "" {
			t.Errorf("%q passed, want refused", target)
		}
	}
	allowed := []string{
		"example.com",
		"https://example.com/path",
		"example.com:443",
		"93.184.215.14",
		"93.184.215.0/24",
		"unresolvable.example",
		"",
	}
	for _, target := range allowed {
		if msg, _ := vetDirectTargets(context.Background(), target); msg != "" {
			t.Errorf("%q refused: %s", target, msg)
		}
	}
}

func TestVetDirectTargetsHonoursOperatorAllowList(t *testing.T) {
	withSharedWorker(t, map[string][]string{"scanner.corp": {"10.20.0.7"}})
	directTargetsAllow = []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
	for _, target := range []string{"10.20.0.7", "10.20.5.0/24", "scanner.corp"} {
		if msg, _ := vetDirectTargets(context.Background(), target); msg != "" {
			t.Errorf("%q refused despite the allow list: %s", target, msg)
		}
	}
	for _, target := range []string{"10.21.0.1", "10.0.0.0/8"} {
		if msg, _ := vetDirectTargets(context.Background(), target); msg == "" {
			t.Errorf("%q passed, want refused", target)
		}
	}
}

func TestVetDirectTargetsOffOnSelfHostedWorker(t *testing.T) {
	withSharedWorker(t, nil)
	directTargetsPublicOnly = false
	if msg, _ := vetDirectTargets(context.Background(), "10.0.0.5"); msg != "" {
		t.Fatalf("self-hosted worker refused a private target: %s", msg)
	}
}

func TestJobDirectTargets(t *testing.T) {
	withSharedWorker(t, nil)
	inputs := map[string]any{"target": "10.0.0.9"}
	if got := jobDirectTargets("a.example", "img", false, inputs); got != nil {
		t.Fatalf("proxied connector = %v, want nothing to vet", got)
	}
	if got := jobDirectTargets("a.example", "img", true, inputs); len(got) != 2 {
		t.Fatalf("direct connector = %v, want asset and input target", got)
	}
	if got := jobDirectTargets("a.example", "", true, nil); got != nil {
		t.Fatalf("job without an image = %v, want nothing (it is refused later)", got)
	}
	connectorsProxied.Store(false)
	if got := jobDirectTargets("a.example", "img", false, nil); len(got) != 1 {
		t.Fatalf("connector without an egress proxy = %v, want the asset", got)
	}
}

func TestVetDirectTargetsReturnsTheAddressesToPin(t *testing.T) {
	withSharedWorker(t, map[string][]string{"Example.com": {"93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c"}})
	lookupTargetHost = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "example.com" {
			t.Fatalf("lookup of %q, want the lowercased name", host)
		}
		return []netip.Addr{netip.MustParseAddr("93.184.215.14"), netip.MustParseAddr("2606:2800:21f:cb07:6820:80da:af6b:8b2c")}, nil
	}
	msg, pinned := vetDirectTargets(context.Background(), "Example.com.", "93.184.215.14")
	if msg != "" || len(pinned) != 1 {
		t.Fatalf("vet = %q, %v; want one pinned name", msg, pinned)
	}
	got := extraHostsFor(pinned)
	want := []string{"example.com:93.184.215.14", "example.com:2606:2800:21f:cb07:6820:80da:af6b:8b2c"}
	if !slices.Equal(got, want) {
		t.Fatalf("extra hosts = %v, want %v", got, want)
	}
}
