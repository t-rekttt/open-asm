package worker

import "testing"

func TestCappedBufferKeepsTheFirstBytes(t *testing.T) {
	c := &cappedBuffer{limit: 5}
	if n, _ := c.Write([]byte("abc")); n != 3 {
		t.Fatalf("short write %d", n)
	}
	if n, _ := c.Write([]byte("defgh")); n != 5 {
		t.Fatalf("an over-limit write must still report success, got %d", n)
	}
	if got := string(c.Bytes()); got != "abcde" || !c.truncated {
		t.Fatalf("got %q truncated=%v", got, c.truncated)
	}
}
