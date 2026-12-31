// Compare HTTP proxying through serve's intercepted listeners.

package scenario

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "serve-http", nodes: 2, setup: magicDNSSetup, run: bodyRun(serveHTTP)},
		scenarioDef{name: "us-serve-http", nodes: 2, userspace: []int{1}, setup: magicDNSSetup, run: bodyRun(serveHTTP)})
}

func serveHTTP(r scenarioRun) error {
	nodes := r.nodes
	ctx, cancel := context.WithTimeout(r.ctx, 100*time.Second)
	defer cancel()
	a, b := nodes[0], nodes[1]
	server := sys.InNetns(ctx, b.netns(), "python3", "-u", "-c", serveHTTPBackend)
	port, _, stop, err := startReady(server)
	if err != nil {
		return err
	}
	defer stop()
	s := newServeClient(r, b)
	defer s.client.transport.CloseIdleConnections()
	state, err := b.status(ctx)
	if err != nil {
		return err
	}
	target := "http://127.0.0.1:" + strings.TrimSpace(port)
	config := map[string]any{"TCP": map[string]any{"8080": map[string]any{"HTTP": true}},
		"Web": map[string]any{"node1.tail.test:8080": map[string]any{"Handlers": map[string]any{
			"/api/":     map[string]string{"Proxy": target + "/base?fixed=1"},
			"/api/deep": map[string]string{"Proxy": target + "/deep"},
			"/down":     map[string]string{"Proxy": "http://127.0.0.1:9"},
			"/redirect": map[string]string{"Redirect": "307:https://${HOST}${REQUEST_URI}"},
			"/move/":    map[string]string{"Redirect": "../dest?q=1&x=2"},
			"/text":     map[string]string{"Text": "hello"},
		}}}}
	data, _ := json.Marshal(config)
	code, text, _, err := s.request(ctx, "POST", string(data), "")
	if err != nil || code != 200 {
		return fail("HTTP serve config: %d %s %v", code, text, err)
	}
	for _, ip := range state.Self.TailscaleIPs {
		out, err := sys.InNetns(ctx, a.netns(), "python3", "-u", "-c", serveHTTPProbe, ip, b.impl.daemon.String()).CombinedOutput()
		if err != nil {
			return fail("serve HTTP %s: %v %s", ip, err, out)
		}
		r.record("serve.http", strings.TrimSpace(string(out)))
	}
	out, err := sys.InNetns(ctx, a.netns(), "python3", "-u", "-c", serveHTTPBoundsProbe, state.Self.TailscaleIPs[0], b.impl.daemon.String()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("HTTP bounds: %v %s", err, out)
	}
	r.record("serve.http.bounds", strings.TrimSpace(string(out)))
	return nil
}

//go:embed scripts/serve_http_backend.py
var serveHTTPBackend string

//go:embed scripts/serve_http_probe.py
var serveHTTPProbe string

//go:embed scripts/serve_http_bounds_probe.py
var serveHTTPBoundsProbe string
