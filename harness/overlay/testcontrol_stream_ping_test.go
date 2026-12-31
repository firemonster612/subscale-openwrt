// Prove the patched MapResponse keeps a queued PingRequest out of lite responses.

package testcontrol

import (
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestSubscalePingRequestOnlyStreams(t *testing.T) {
	s := &Server{}
	s.AddFakeNode()
	nk := s.AllNodes()[0].Key
	s.mu.Lock()
	s.updates = map[tailcfg.NodeID]chan updateType{s.nodes[nk].ID: make(chan updateType, 1)}
	s.mu.Unlock()
	pr := &tailcfg.PingRequest{URL: "http://control/ping", Types: "c2n"}
	if !s.AddPingRequest(nk, pr) {
		t.Fatal("AddPingRequest did not queue")
	}

	lite := mapResponse(t, s, nk, false)
	if lite.PingRequest != nil {
		t.Fatal("lite map response carried the PingRequest")
	}
	if !s.hasPendingRawMapMessage(nk) {
		t.Fatal("lite map response dropped the queued PingRequest")
	}
	if got := mapResponse(t, s, nk, true).PingRequest; got != pr {
		t.Fatalf("streaming PingRequest = %v, want %v", got, pr)
	}
}

func mapResponse(t *testing.T, s *Server, nk key.NodePublic, stream bool) *tailcfg.MapResponse {
	t.Helper()
	req := &tailcfg.MapRequest{NodeKey: nk, OmitPeers: !stream, Stream: stream, Version: tailcfg.CurrentCapabilityVersion}
	res, err := s.MapResponse(req)
	if err != nil || res == nil {
		t.Fatalf("MapResponse(stream=%v) = %v, %v", stream, res, err)
	}
	return res
}

func TestSubscaleAffectedSignaturesReadWhileUpdated(t *testing.T) {
	s := &Server{}
	s.AddFakeNode()
	nk := s.AllNodes()[0].Key
	stop := make(chan struct{})
	var writer sync.WaitGroup
	writer.Go(func() {
		signature := []byte{1}
		for {
			select {
			case <-stop:
				return
			default:
				s.mu.Lock()
				s.nodes[nk].KeySignature = signature
				s.mu.Unlock()
			}
		}
	})
	defer writer.Wait()
	defer close(stop)
	for range 100 {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/machine/tka/affected-sigs", strings.NewReader("{}"))
		s.serveTKAAffectedSigs(w, r)
		if w.Code != 200 {
			t.Fatalf("signatures HTTP status %d: %s", w.Code, w.Body)
		}
	}
}
