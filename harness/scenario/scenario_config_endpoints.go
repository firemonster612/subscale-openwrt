// Compare explicitly configured endpoints at the control, status and debug interfaces.

package scenario

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
)

const configEndpoint4 = "192.0.2.7:12345"
const configEndpoint6 = "[2001:db8::7]:23456"

func init() {
	register(scenarioDef{name: "config-endpoints", nodes: 1, run: idleRun(configEndpoints)})
}

func configEndpoints(r scenarioRun) error {
	n := r.nodes[0]
	n.stop()
	path := filepath.Join(n.dir, "config.json")
	writeConfig := func(endpoints []string) error {
		cfg := map[string]any{"version": "alpha0", "serverURL": r.t.url, "authKey": "config-key",
			"hostname": "static-endpoints", "acceptDNS": false, "netfilterMode": "off"}
		if endpoints != nil {
			cfg["StaticEndpoints"] = endpoints
		}
		b, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		return os.WriteFile(path, b, 0600)
	}
	var explicit atomic.Pointer[[]string]
	previous := r.t.control.HoldMapRequest
	r.t.control.HoldMapRequest = func(req *tailcfg.MapRequest) func() {
		if !req.Stream && len(req.Endpoints) != 0 {
			var selected []string
			for i, addr := range req.Endpoints {
				if i < len(req.EndpointTypes) && req.EndpointTypes[i] == tailcfg.EndpointExplicitConf {
					selected = append(selected, addr.String())
				}
			}
			slices.Sort(selected)
			explicit.Store(&selected)
		}
		return previous(req)
	}
	if err := writeConfig([]string{configEndpoint4, configEndpoint4, ""}); err != nil {
		return err
	}
	n.daemonArgs = []string{"--config=" + path}
	if err := n.start(r.ctx, n.impl); err != nil {
		return err
	}
	if err := r.waitRunning(n); err != nil {
		return err
	}
	if err := checkConfigEndpoints(r, &explicit, "startup", []string{configEndpoint4}); err != nil {
		return err
	}
	for _, tc := range []struct {
		name string
		want []string
	}{{"reload", []string{configEndpoint6}}, {"clear", nil}} {
		if err := writeConfig(tc.want); err != nil {
			return err
		}
		if err := recordAPI(r, n, "POST", "reload-config", ""); err != nil {
			return err
		}
		if err := checkConfigEndpoints(r, &explicit, tc.name, tc.want); err != nil {
			return err
		}
	}
	return nil
}

func checkConfigEndpoints(r scenarioRun, explicit *atomic.Pointer[[]string], stage string, want []string) error {
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	if err := sys.WaitFor(ctx, func() (bool, error) {
		got := explicit.Load()
		return got != nil && slices.Equal(*got, want), nil
	}); err != nil {
		return fail("%s: control did not receive configured endpoints %v: %v", stage, want, err)
	}
	r.record(stage+".control", *explicit.Load())
	n := r.nodes[0]
	for _, command := range [][]string{{"status", "--json"}, {"debug", "netmap"}} {
		if err := sys.WaitFor(ctx, func() (bool, error) {
			got, err := configEndpointsFromCLI(ctx, n, command)
			return slices.Equal(got, want), err
		}); err != nil {
			return fail("%s: %v did not report endpoints %v: %v", stage, command, want, err)
		}
		r.record(stage+"."+command[0], want)
	}
	return nil
}

func configEndpointsFromCLI(ctx context.Context, n *node, command []string) ([]string, error) {
	out, stderr, status, err := n.cli(ctx, command...)
	if err != nil || status != 0 {
		return nil, fail("%v: %d %q: %v", command, status, stderr, err)
	}
	var decoded struct {
		Self     struct{ Addrs []string }
		SelfNode struct{ Endpoints []netip.AddrPort }
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		return nil, err
	}
	addrs := decoded.Self.Addrs
	for _, addr := range decoded.SelfNode.Endpoints {
		addrs = append(addrs, addr.String())
	}
	return slices.DeleteFunc(addrs, func(addr string) bool { return addr != configEndpoint4 && addr != configEndpoint6 }), nil
}
