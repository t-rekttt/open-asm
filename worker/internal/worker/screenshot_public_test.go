package worker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// On a shared worker a screenshot job must not reach a local address: the
// target's name may resolve to the worker's own network.
func TestScreenshotOnSharedWorkerReachesOnlyPublicAddresses(t *testing.T) {
	log := NewTuiLogger(nil, "test")
	b, l, err := launchBrowser(log)
	if err != nil {
		t.Skipf("chromium unavailable: %v", err)
	}
	t.Cleanup(func() { _ = b.Close(); l.Kill(); l.Cleanup() })

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<h1>internal</h1>"))
	}))
	defer srv.Close()

	old := screenshotPublicOnly
	t.Cleanup(func() { screenshotPublicOnly = old })

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Control: a dedicated worker does reach it.
	screenshotPublicOnly = false
	if _, err := TakeScreenshotBase64(ctx, b, srv.URL); err != nil {
		t.Fatalf("control screenshot: %v", err)
	}
	if hits.Load() == 0 {
		t.Fatal("control: the local server was never reached")
	}

	hits.Store(0)
	screenshotPublicOnly = true
	_, _ = TakeScreenshotBase64(ctx, b, srv.URL)
	if screenshotProxyCheckErr != nil {
		t.Skipf("chromium ignores per-context proxies: %v", screenshotProxyCheckErr)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("a shared worker's screenshot reached a local address (%d requests)", n)
	}
}
