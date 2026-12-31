// Compare routecheck reports and forwarding with two routers for one prefix.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/key"

	"subscale/harness/sys"
)

var routecheckTimestamp = regexp.MustCompile(`\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)`)

func pingSubnetRoutecheck(r scenarioRun, keys [3]key.NodePublic, route netip.Prefix) error {
	client, standby := r.nodes[0], r.nodes[2]
	omitted, err := client.omits("routecheck")
	if err != nil {
		return err
	}
	if omitted {
		return routecheckAPI(r, "", 404)
	}
	if err := routecheckAPI(r, "", 204); err != nil {
		return err
	}
	if err := recordAPI(r, client, "GET", "routecheck", ""); err != nil {
		return err
	}
	if err := routecheckAPI(r, "?probe=true&timeout=0", 200); err != nil {
		return err
	}
	if err := sys.IP(r.ctx, "-n", standby.netns(), "addr", "add", "10.123.0.1/32", "dev", "lo"); err != nil {
		return err
	}
	if _, err := standby.patchPrefs(r.ctx,
		`{"AdvertiseRoutes":["10.123.0.0/24"],"AdvertiseRoutesSet":true}`); err != nil {
		return err
	}
	peer := r.t.control.Node(keys[2]).Clone()
	peer.AllowedIPs = append(peer.AllowedIPs, route)
	self := r.t.control.Node(keys[0]).Clone()
	self.CapMap = tailcfg.NodeCapMap{nodecap.ClientSideReachability: nil, nodecap.ClientSideReachabilityRouteCheck: nil}
	if !r.t.control.AddRawMapResponse(keys[2], &tailcfg.MapResponse{Node: peer}) ||
		!r.t.control.AddRawMapResponse(keys[0], &tailcfg.MapResponse{Node: self, PeersChanged: []*tailcfg.Node{peer}}) {
		return fmt.Errorf("inject standby router and routecheck capabilities")
	}
	if err := waitPeers(r.ctx, client, 10*time.Second, "standby subnet route", func(st nodeStatus) bool {
		p := st.Peer[keys[2].String()]
		return p != nil && slices.Contains(p.AllowedIPs, route.String())
	}); err != nil {
		return err
	}
	if err := pingUntilDirect(r.ctx, client, r.addresses[2]); err != nil {
		return err
	}
	if err := routecheckAPI(r, "?probe=true&timeout=1s", 200, r.addresses[1], r.addresses[2]); err != nil {
		return err
	}
	for _, args := range [][]string{{}, {"--json"}, {"--format=json-line", "--json"}} {
		if err := routecheckCLI(r, args...); err != nil {
			return err
		}
	}
	if err := sys.IP(r.ctx, "-n", r.nodes[1].netns(), "link", "set", "eth0", "down"); err != nil {
		return err
	}
	primary := r.t.control.Node(keys[1])
	if !r.t.control.AddRawMapResponse(keys[0], &tailcfg.MapResponse{
		OnlineChange: map[tailcfg.NodeID]bool{primary.ID: false},
	}) {
		return fmt.Errorf("inject primary router offline")
	}
	if err := waitRoutecheck(r, r.addresses[2]); err != nil {
		return err
	}
	if err := routecheckAPI(r, "", 200, r.addresses[2]); err != nil {
		return err
	}
	if err := routecheckCLI(r, "--probe", "--json"); err != nil {
		return err
	}
	// The reference uses the route manager's tie break even after routecheck
	// discovers that the standby is the only reachable router.
	out, code, err := r.observe(client, "ping", "-c", "1", "--timeout=1s", "10.123.0.1")
	if err == nil && code == 0 {
		return fmt.Errorf("subnet ping unexpectedly failed over: %s", out)
	}
	return err
}

func routecheckAPI(r scenarioRun, query string, want int, addresses ...string) error {
	path := "/localapi/v0/routecheck" + query
	code, body, err := r.nodes[0].localAPIRequest(r.ctx, "POST", path, "")
	if err != nil {
		return err
	}
	r.record("node0.routecheck-api", localAPIStatus{
		Method: "POST", Path: path, Status: code, Body: routecheckTimestamp.ReplaceAllString(body, "<time>"),
	})
	if code != want {
		return fmt.Errorf("POST %s: got %d, want %d: %s", path, code, want, body)
	}
	if code != 200 {
		return nil
	}
	got, err := routecheckAddresses(body)
	if err != nil {
		return err
	}
	if !slices.Equal(got, addresses) {
		return fmt.Errorf("routecheck reachable addresses: got %v, want %v", got, addresses)
	}
	return nil
}

func waitRoutecheck(r scenarioRun, addresses ...string) error {
	ctx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	err := sys.WaitFor(ctx, func() (bool, error) {
		code, body, err := r.nodes[0].localAPIRequest(ctx, "POST", "/localapi/v0/routecheck", "")
		if err != nil || code != 200 {
			return false, err
		}
		got, err := routecheckAddresses(body)
		return slices.Equal(got, addresses), err
	})
	if err != nil {
		return fmt.Errorf("waiting for background routecheck report with %v: %w", addresses, err)
	}
	return nil
}

func routecheckAddresses(body string) ([]string, error) {
	var report struct {
		Reachable []struct{ Addr string }
	}
	if err := json.Unmarshal([]byte(body), &report); err != nil {
		return nil, err
	}
	got := make([]string, 0, len(report.Reachable))
	for _, n := range report.Reachable {
		got = append(got, n.Addr)
	}
	return got, nil
}

func routecheckCLI(r scenarioRun, args ...string) error {
	args = append([]string{"routecheck"}, args...)
	out, stderr, code, err := r.nodes[0].cli(r.ctx, args...)
	if err != nil {
		return err
	}
	r.record("node0.routecheck-cli", cliResult{
		Args: args, Exit: code, Stdout: routecheckTimestamp.ReplaceAllString(out, "<time>"), Stderr: stderr,
	})
	if code != 0 {
		return fmt.Errorf("tailscale %v exited %d: %s", args, code, stderr)
	}
	return nil
}
