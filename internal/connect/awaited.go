package connect

import (
	"net"
	"sync"
	"time"
)

// awaited gives a tunnel until deadline to deliver its first byte and steps aside once it has. Until then the
// caller's own read deadline still applies when it is the earlier of the two.
type awaited struct {
	net.Conn
	deadline time.Time
	mu       sync.Mutex
	caller   time.Time
	spoken   bool
}

func (c *awaited) Read(p []byte) (int, error) {
	c.mu.Lock()
	if !c.spoken {
		c.Conn.SetReadDeadline(earliest(c.caller, c.deadline))
	}
	c.mu.Unlock()
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if !c.spoken {
			c.spoken = true
			c.Conn.SetReadDeadline(c.caller)
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *awaited) SetDeadline(t time.Time) error {
	if err := c.Conn.SetWriteDeadline(t); err != nil {
		return err
	}
	return c.SetReadDeadline(t)
}

func (c *awaited) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.caller = t
	if c.spoken {
		return c.Conn.SetReadDeadline(t)
	}
	return c.Conn.SetReadDeadline(earliest(t, c.deadline))
}

func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}
