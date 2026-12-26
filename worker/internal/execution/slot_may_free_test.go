package execution

import (
	"context"
	"testing"
	"time"

	"oasm-worker/internal/runtime"
)

// A queued job must not give up while the slot it waits for is held by a run
// that is still inside its own timeout: a nuclei scan as long as the wait
// budget failed every job queued behind it.
func TestManagerSlotMayFree(t *testing.T) {
	const nuclei, zap = "ghcr.io/open-asm/nuclei:1.0.0", "ghcr.io/open-asm/zap:1.0.0"
	m := NewManager(runtime.NewFakeRuntime(), 0)
	m.SetPool(NewPoolManager(ConnectorIdleTimeout, 1, 1))
	waiting := JobSpec{Tool: "nuclei", Image: nuclei, JobID: "waiting"}
	now := time.Now()
	if m.SlotMayFree(waiting, true, now) {
		t.Fatal("nothing runs: no slot can free")
	}

	id, err := m.Submit(context.Background(), JobSpec{Tool: "nuclei", Image: nuclei, JobID: "holder", Limits: map[string]any{JobTimeoutSecondsKey: 600}})
	if err != nil {
		t.Fatal(err)
	}
	other := JobSpec{Tool: "zap", Image: zap, JobID: "other"}
	for _, tc := range []struct {
		name     string
		spec     JobSpec
		nodeWide bool
		after    time.Duration
		want     bool
	}{
		{"holder inside its timeout", waiting, false, 9 * time.Minute, true},
		{"holder being cancelled at its timeout", waiting, false, 10*time.Minute + time.Second, true},
		{"holder past its timeout is wedged", waiting, false, 11 * time.Minute, false},
		{"another image does not hold this image's slot", other, false, time.Minute, false},
		{"any image holds the node budget", other, true, time.Minute, true},
	} {
		if got := m.SlotMayFree(tc.spec, tc.nodeWide, now.Add(tc.after)); got != tc.want {
			t.Errorf("%s: SlotMayFree = %t, want %t", tc.name, got, tc.want)
		}
	}

	if err := m.Cancel(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if m.SlotMayFree(waiting, true, now) {
		t.Error("a cancelled run holds no slot")
	}
}

// Nothing bounds a run without a timeout, so it never extends the wait.
func TestManagerSlotMayFreeIgnoresUnboundedRuns(t *testing.T) {
	m := NewManager(runtime.NewFakeRuntime(), 0)
	m.SetPool(NewPoolManager(ConnectorIdleTimeout, 1, 1))
	spec := JobSpec{Tool: "nuclei", Image: "ghcr.io/open-asm/nuclei:1.0.0", JobID: "r-0"}
	if _, err := m.Submit(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	if m.SlotMayFree(spec, true, time.Now()) {
		t.Error("a run without a timeout must not count")
	}
}
