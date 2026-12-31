// Add a sink for PingRequest replies, which testcontrol only routes for c2n.

package testcontrol

import (
	"io"
	"net/http"
	"strings"
)

// PingReply is one request a node sent to a PingRequest URL.
type PingReply struct {
	Method        string
	Body          []byte
	Noise         bool
	Header        http.Header
	ContentLength int64
}

// EnablePingSink routes /ping-sink/<token> to the channel PingSink returns.
func (s *Server) EnablePingSink() {
	s.initMuxOnce.Do(s.initMux)
	s.mux.HandleFunc("/ping-sink/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if ch, ok := s.subscale.pings.Load(strings.TrimPrefix(r.URL.Path, "/ping-sink/")); ok {
			noise := r.Context().Value(peerMachinePublicContextKey{}) != nil
			select {
			case ch.(chan PingReply) <- PingReply{
				Method: r.Method, Body: body, Noise: noise,
				Header: r.Header.Clone(), ContentLength: r.ContentLength,
			}:
			default:
			}
		}
	})
}

// PingSink returns the replies to path /ping-sink/<token>.
func (s *Server) PingSink(token string) <-chan PingReply {
	ch := make(chan PingReply, 8)
	s.subscale.pings.Store(token, ch)
	return ch
}
