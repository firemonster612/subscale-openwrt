// Pin the startup ordering between LocalAPI status and control-map checks.

package scenario

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
)

func TestIPNMapsWaitsForSelfMap(t *testing.T) {
	n := &node{dir: t.TempDir()}
	ln, err := net.Listen("unix", n.socket())
	if err != nil {
		t.Fatal(err)
	}
	// A loaded private key does not imply that a self map has arrived. Force
	// that status first, then fail LocalAPI so the test stops at this boundary.
	requests := 0
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests == 1 {
			fmt.Fprintf(w, `{"HaveNodeKey":true,"Self":{"PublicKey":%q}}`, (key.NodePublic{}).String())
			return
		}
		http.Error(w, "status unavailable", http.StatusServiceUnavailable)
	}))
	server.Listener.Close()
	server.Listener = ln
	server.Start()
	defer server.Close()
	err = checkIPNMaps(t.Context(), &topology{control: &testcontrol.Server{}}, n)
	if err == nil || !strings.Contains(err.Error(), "503 Service Unavailable") {
		t.Fatalf("map check used a key before the self map arrived: %v", err)
	}
}
