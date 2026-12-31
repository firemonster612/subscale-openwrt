// HoldUpdates lets a scenario keep control from pushing a node anything on its map stream
// for a while: the stream wakes for an update, then waits (testcontrol_patch.py) until the
// hold is released or the stream ends. A new stream still gets its first map.

package testcontrol

import (
	"context"
	"sync"

	"tailscale.com/types/key"
)

type updateHolds struct {
	mu   sync.Mutex
	held map[key.NodePublic]chan struct{}
}

// HoldUpdates holds every map control would push to k's map stream until release is
// called; the update that woke the stream is then sent.
func (s *Server) HoldUpdates(k key.NodePublic) (release func()) {
	h := &s.subscale.holds
	ch := make(chan struct{})
	h.mu.Lock()
	if h.held == nil {
		h.held = map[key.NodePublic]chan struct{}{}
	}
	h.held[k] = ch
	h.mu.Unlock()
	return sync.OnceFunc(func() {
		h.mu.Lock()
		delete(h.held, k)
		h.mu.Unlock()
		close(ch)
	})
}

// awaitUpdateRelease blocks k's map stream while it is held.
func (s *Server) awaitUpdateRelease(ctx context.Context, k key.NodePublic) {
	h := &s.subscale.holds
	h.mu.Lock()
	ch := h.held[k]
	h.mu.Unlock()
	if ch == nil {
		return
	}
	select {
	case <-ch:
	case <-ctx.Done():
	}
}
