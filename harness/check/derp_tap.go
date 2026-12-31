// Tap the real DERP server's client connections to observe and inject frames.

package check

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"sync"

	"tailscale.com/derp"
)

type derpObserved struct {
	conn   *derpTestConn
	typeID derp.FrameType
	body   []byte
}

// The tap sits above TLS. It observes frames without replacing server behavior,
// and serializes injected control frames with the real server's writes.
type derpTestConn struct {
	net.Conn
	mu       sync.Mutex
	readMu   sync.Mutex
	pending  []byte
	early    []byte // read past the HTTP request: a fast-start client's first frames
	observed chan<- derpObserved
}

func (c *derpTestConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	//lint:ignore SA2001 This lock is a read barrier controlled by the backpressure test, not a critical section.
	c.readMu.Unlock()
	var n int
	var err error
	if len(c.early) > 0 {
		n = copy(p, c.early)
		c.early = c.early[n:]
	} else {
		n, err = c.Conn.Read(p)
	}
	c.pending = append(c.pending, p[:n]...)
	for len(c.pending) >= 5 {
		size := int(binary.BigEndian.Uint32(c.pending[1:5]))
		if size > derp.MaxPacketSize+128 {
			return 0, fmt.Errorf("oversized client frame")
		}
		if len(c.pending) < 5+size {
			break
		}
		t := derp.FrameType(c.pending[0])
		if t == derp.FrameClientInfo || t == derp.FrameNotePreferred || t == derp.FramePong {
			c.observed <- derpObserved{c, t, bytes.Clone(c.pending[5 : 5+size])}
		}
		c.pending = c.pending[5+size:]
	}
	return n, err
}
func (c *derpTestConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Conn.Write(p)
}
func (c *derpTestConn) frame(t derp.FrameType, p []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Split headers at every byte; the TLS layer may also coalesce them.
	h := []byte{byte(t), 0, 0, 0, 0}
	binary.BigEndian.PutUint32(h[1:], uint32(len(p)))
	for _, b := range h {
		if _, err := c.Conn.Write([]byte{b}); err != nil {
			return err
		}
	}
	_, err := c.Conn.Write(p)
	return err
}

type derpHijacker struct {
	http.ResponseWriter
	observed chan<- derpObserved
}

func (w derpHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, rw, err := w.ResponseWriter.(http.Hijacker).Hijack()
	if err != nil {
		return nil, nil, err
	}
	early, err := rw.Reader.Peek(rw.Reader.Buffered())
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	tap := &derpTestConn{Conn: c, early: bytes.Clone(early), observed: w.observed}
	return tap, bufio.NewReadWriter(bufio.NewReader(tap), bufio.NewWriter(tap)), nil
}

func derpObserve(ctx context.Context, events <-chan derpObserved, want derp.FrameType) (derpObserved, error) {
	select {
	case e := <-events:
		if e.typeID != want {
			return e, fmt.Errorf("client frame %v, want %v", e.typeID, want)
		}
		return e, nil
	case <-ctx.Done():
		return derpObserved{}, ctx.Err()
	}
}
