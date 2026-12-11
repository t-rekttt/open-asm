package worker

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidSessionID(t *testing.T) {
	for _, ok := range []string{"sess-1", "call_abc123", "toolu_01AbC", "conv:1.2", "f47ac10b-58cc-4372-a567-0e02b2c3d479"} {
		if !validSessionID(ok) {
			t.Errorf("%q should be accepted", ok)
		}
	}
	for _, bad := range []string{"", ".", "..", "../x", "a/b", `a\b`, "/abs", "a b", "x\x00y"} {
		if validSessionID(bad) {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestNewSessionSandboxRefusesTraversal(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(filepath.Dir(root), "keep-me")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(outside) })

	if _, err := newSessionSandbox(root, "..", nil); err == nil {
		t.Fatal("expected an error for session id ..")
	}
	if _, err := newSessionSandbox(root, "../keep-me", nil); err == nil {
		t.Fatal("expected an error for a session id with a path separator")
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("directory outside the root was touched: %v", err)
	}
}
