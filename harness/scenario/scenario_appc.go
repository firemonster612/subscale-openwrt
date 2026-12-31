// Compare app connector DNS forwarding, route advertisements, and profile state.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"subscale/harness/sys"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func init() {
	register(scenarioDef{name: "appc", nodes: 2, setup: appcSetup, acceptDNS: true,
		prepareNode: prepareExitDNSNode, run: bodyRun(withAddresses(appConnector))})
}

func appcSetup(r *scenarioRun) error {
	if err := magicDNSSetup(r); err != nil {
		return err
	}
	r.t.control.ModifyFirstMapResponse = nil
	r.t.control.AllNodesSameUser = false
	return nil
}

func appConnector(r scenarioRun) error {
	peer, connector := r.nodes[0], r.nodes[1]
	ports, k, err := peerAPIPorts(r.ctx, r.t, connector)
	if err != nil {
		return err
	}
	if err := appcConfig(r, connector, k); err != nil {
		return err
	}
	policy := netip.MustParsePrefix("198.51.100.0/24")
	learned := netip.MustParsePrefix("192.0.2.80/32")
	if err := waitAppcRoutes(r, k, policy); err != nil {
		return err
	}
	url := fmt.Sprintf("http://%s:%d/dns-query?q=", r.addresses[1], ports["peerapi4"])
	for _, q := range []string{"ignored.test", "external.test", "sub.example.test"} {
		out, err := sys.InNetns(r.ctx, peer.netns(), "curl", "-fsS", "--max-time", "8", url+q).CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != `["192.0.2.80"]` {
			return fail("app connector DoH %s: %s (%v)", q, out, err)
		}
		r.record("dns."+q, string(out))
		if q == "ignored.test" {
			if err := waitAppcRoutes(r, k, policy); err != nil {
				return err
			}
		}
	}
	if err := waitAppcRoutes(r, k, policy, learned); err != nil {
		return err
	}
	if err := recordAppcState(r, connector); err != nil {
		return err
	}
	if err := appcViews(r, connector, k); err != nil {
		return err
	}
	return appcRestart(r, connector, k)
}

func appcViews(r scenarioRun, n *node, k key.NodePublic) error {
	peer := r.nodes[0]
	if err := recordCLI(r, peer, "appc-routes"); err != nil {
		return err
	}
	if err := recordAPI(r, peer, "GET", "appc-route-info", ""); err != nil {
		return err
	}
	peerKey, err := peer.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	inactive, err := c2nSend(r.ctx, r.t, peerKey, c2nCase{method: "GET", target: "/appconnector/routes"})
	if err != nil {
		return err
	}
	r.record("inactive c2n GET /appconnector/routes", inactive)
	for _, args := range [][]string{
		{"appc-routes"}, {"appc-routes", "--all"}, {"appc-routes", "--map"},
		{"appc-routes", "-n", "--all", "--map"}, {"appc-routes", "--all", "--map"},
	} {
		if err := recordCLI(r, n, args...); err != nil {
			return err
		}
	}
	for _, path := range []string{"appc-route-info", "conn25/state"} {
		for _, method := range []string{"GET", "POST"} {
			if err := recordAPI(r, n, method, path, ""); err != nil {
				return err
			}
		}
	}
	for _, path := range []string{"/appconnector/routes", "/conn25/state"} {
		for _, method := range []string{"GET", "POST"} {
			out, err := c2nSend(r.ctx, r.t, k, c2nCase{method: method, target: path})
			if err != nil {
				return err
			}
			r.record("c2n "+method+" "+path, out)
		}
	}
	return nil
}

func appcRestart(r scenarioRun, n *node, k key.NodePublic) error {
	if err := n.restart(r.ctx, n.impl); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.ctx, 12*time.Second)
	defer cancel()
	var response map[string]any
	err := sys.WaitFor(ctx, func() (bool, error) {
		status, err := n.statusWithoutPeers(ctx)
		if err != nil || status.BackendState != "Running" {
			return false, err
		}
		response, err = c2nSend(ctx, r.t, k, c2nCase{method: "GET", target: "/appconnector/routes"})
		body, _ := response["body"].(string)
		return strings.Contains(body, `"sub.example.test":["192.0.2.80"]`), err
	})
	if err != nil {
		return fail("connector routes after restart: %v (%v)", response, err)
	}
	r.record("restored c2n GET /appconnector/routes", response)
	return recordAPI(r, n, "GET", "appc-route-info", "")
}

func appcConfig(r scenarioRun, n *node, k key.NodePublic) error {
	r.t.control.SetNodeCapMap(k, tailcfg.NodeCapMap{
		"store-appc-routes": {},
		"tailscale.com/app-connectors": {
			`{"connectors":["*"],"domains":["External.test","*.unused.test","*.example.test","never.test"],"routes":["198.51.100.0/24"]}`,
			`{"connectors":["tag:unmatched"],"domains":["ignored.test"],"routes":["203.0.113.0/24"]}`,
		},
	})
	_, err := n.patchPrefs(r.ctx, `{"AppConnector":{"Advertise":true},"AppConnectorSet":true}`)
	return err
}

func waitAppcRoutes(r scenarioRun, k key.NodePublic, want ...netip.Prefix) error {
	ctx, cancel := context.WithTimeout(r.ctx, 12*time.Second)
	defer cancel()
	var got []netip.Prefix
	if err := sys.WaitFor(ctx, func() (bool, error) {
		n := r.t.control.Node(k)
		got = n.Hostinfo.RoutableIPs().AsSlice()
		return n.Hostinfo.AsStruct().AppConnector.EqualBool(true) && slices.Equal(got, want), nil
	}); err != nil {
		return fail("Hostinfo AppConnector or routes: got %v, want %v", got, want)
	}
	r.record("control.routes", got)
	return nil
}

func recordAppcState(r scenarioRun, n *node) error {
	ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	defer cancel()
	var routeInfo []byte
	err := sys.WaitFor(ctx, func() (bool, error) {
		state, err := os.ReadFile(filepath.Join(n.dir, "state"))
		if err != nil {
			return false, err
		}
		var entries map[string][]byte
		if err := json.Unmarshal(state, &entries); err != nil {
			return false, err
		}
		for k, v := range entries {
			if strings.HasPrefix(k, "profile-") && strings.HasSuffix(k, "||_routeInfo") {
				routeInfo = v
				return strings.Contains(string(v), `"sub.example.test":["192.0.2.80"]`), nil
			}
		}
		return false, nil
	})
	if err != nil {
		return fail("profile _routeInfo: %s (%v)", routeInfo, err)
	}
	r.record("profile.routeInfo", string(routeInfo))
	return nil
}
