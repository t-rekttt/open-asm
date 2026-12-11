package worker

import (
	"bytes"
	"sync"
)

// maxJobOutputBytes bounds the output kept from one built-in tool run. It
// stays under core-api's 64 MB gRPC message limit with room for the rest of
// the request.
const maxJobOutputBytes = 48 << 20

// cappedBuffer keeps the first limit bytes written to it and drops the rest,
// while still reporting every write as complete so the writer is not stopped
// mid-run. Safe for a process's stdout and stderr writing at once.
type cappedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := c.limit - c.buf.Len(); room < len(p) {
		if room > 0 {
			c.buf.Write(p[:room])
		}
		c.truncated = true
		return len(p), nil
	}
	c.buf.Write(p)
	return len(p), nil
}

func (c *cappedBuffer) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Bytes()
}
