// Compare client counter changes caused by control and Linux network events.

package scenario

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func init() {
	register(scenarioDef{name: "metrics-omissions", nodes: 1, run: bodyRun(metricsOmissions)})
}

func metricsOmissions(r scenarioRun) error {
	return recordClientMetrics(r, r.nodes[0], "client-feature-series", func(name string) bool {
		return name == captivePortalMetric ||
			strings.HasPrefix(name, "cert_acme_") ||
			strings.HasPrefix(name, "controlclient_setdns") ||
			strings.HasPrefix(name, "peerapi_") || name == "localapi_file_put" ||
			strings.HasPrefix(name, "magicsock_cached_peer_contact_") ||
			strings.HasPrefix(name, "magicsock_disco_local_alloc_") ||
			strings.HasPrefix(name, "appc_store_routes_") ||
			strings.HasPrefix(name, "portmap_") ||
			name == "tundev_txq_drops"
	})
}

func scrapeCounters(ctx context.Context, n *node, names ...string) ([]int64, error) {
	body, err := n.localAPI(ctx, "/localapi/v0/metrics")
	if err != nil {
		return nil, err
	}
	values := make([]int64, len(names))
	for i, name := range names {
		_, sample, ok := strings.Cut("\n"+body, "\n"+name+" ")
		if !ok {
			return nil, fmt.Errorf("missing counter %s", name)
		}
		value, _, _ := strings.Cut(sample, "\n")
		values[i], err = strconv.ParseInt(value, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	return values, nil
}

func metricsSignedPeer(r scenarioRun, n *node) error {
	ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	defer cancel()
	self, err := n.nodeKey(ctx)
	if err != nil {
		return err
	}
	const signature = "controlclient_patch_keysig"
	const equal = "controlclient_patchified_peer_equal"
	const promoted = "controlclient_patchified_peer"
	const full = "controlclient_map_response_handled_full_rebuild"
	const incremental = "controlclient_map_response_handled_incrementally"
	peerKey := key.NewNode().Public()
	addresses := []netip.Prefix{netip.MustParsePrefix("100.65.0.42/32")}
	peer := &tailcfg.Node{ID: 42, StableID: "metrics-peer", Key: peerKey, User: 42,
		Name: "metrics-peer", Addresses: addresses, AllowedIPs: addresses,
		Hostinfo: (&tailcfg.Hostinfo{Hostname: "metrics-peer"}).View(), KeySignature: []byte{1}}
	send := func(p *tailcfg.Node) error {
		if !r.t.control.AddRawMapResponse(self, &tailcfg.MapResponse{PeersChanged: []*tailcfg.Node{p}}) {
			return fmt.Errorf("inject signed peer")
		}
		return nil
	}
	if err := send(peer); err != nil {
		return err
	}
	if err := waitPeers(ctx, n, 4*time.Second, "signed metrics peer", func(s nodeStatus) bool {
		return s.Peer[peerKey.String()] != nil
	}); err != nil {
		return err
	}
	before, err := scrapeCounters(ctx, n, signature, equal, promoted, full, incremental)
	if err != nil {
		return err
	}
	peer = peer.Clone()
	peer.KeySignature = []byte{2}
	if err := send(peer); err != nil {
		return err
	}
	if err := sys.WaitFor(ctx, func() (bool, error) {
		values, err := scrapeCounters(ctx, n, signature)
		return err == nil && values[0] == before[0]+1, err
	}); err != nil {
		return fmt.Errorf("changed signature: %w", err)
	}
	if err := send(peer); err != nil {
		return err
	}
	var after []int64
	if err := sys.WaitFor(ctx, func() (bool, error) {
		after, err = scrapeCounters(ctx, n, signature, equal, promoted, full, incremental)
		return err == nil && after[2] >= before[2]+2 && after[4] > before[4], err
	}); err != nil {
		return fmt.Errorf("repeated signed peer: %w", err)
	}
	delta := []int64{after[0] - before[0], after[1] - before[1]}
	for _, i := range []int{3, 4} {
		delta = append(delta, after[i]-before[i])
	}
	r.record("signed-peer-metric-delta", delta)
	for _, count := range delta {
		if count != 1 {
			return fmt.Errorf("changed and repeated signature added %v to keysig, equal, full and incremental, want [1 1 1 1]", delta)
		}
	}
	return nil
}

func metricsDuplicateAddress(ctx context.Context, n *node) error {
	const equal = "netmon_link_change_eq"
	wait := func() error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(1250 * time.Millisecond):
			return nil
		}
	}
	if err := wait(); err != nil {
		return err
	}
	before, err := scrapeCounters(ctx, n, equal)
	if err != nil {
		return err
	}
	if err := sys.IP(ctx, "-n", n.netns(), "addr", "replace", "198.18.0.1/24", "dev", "metrics0"); err != nil {
		return err
	}
	if err := wait(); err != nil {
		return err
	}
	after, err := scrapeCounters(ctx, n, equal)
	if err != nil {
		return err
	}
	if delta := after[0] - before[0]; delta != 0 {
		return fmt.Errorf("duplicate RTM_NEWADDR incremented %s by %d", equal, delta)
	}
	return nil
}

func metricsLinkChange(r scenarioRun, n *node) error {
	ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	defer cancel()
	const major = "netmon_link_change_major"
	before, err := scrapeCounters(ctx, n, major)
	if err != nil {
		return err
	}
	for _, args := range [][]string{
		{"link", "add", "metrics0", "type", "dummy"},
		{"link", "set", "metrics0", "up"},
		{"addr", "add", "198.18.0.1/24", "dev", "metrics0"},
	} {
		if err := sys.IP(ctx, append([]string{"-n", n.netns()}, args...)...); err != nil {
			return err
		}
	}
	waitMajor := func(previous int64) (int64, error) {
		var value int64
		err := sys.WaitFor(ctx, func() (bool, error) {
			values, err := scrapeCounters(ctx, n, major)
			if err != nil {
				return false, err
			}
			value = values[0]
			return value > previous, nil
		})
		return value, err
	}
	up, err := waitMajor(before[0])
	if err != nil {
		return fmt.Errorf("secondary interface up: %w", err)
	}
	if err := metricsDuplicateAddress(ctx, n); err != nil {
		return err
	}
	if err := sys.IP(ctx, "-n", n.netns(), "link", "set", "metrics0", "down"); err != nil {
		return err
	}
	down, err := waitMajor(up)
	if err != nil {
		return fmt.Errorf("secondary interface down: %w", err)
	}
	if down-up != 1 {
		return fmt.Errorf("secondary interface down incremented %s by %d", major, down-up)
	}
	r.record("secondary-link-down-major-delta", down-up)
	return nil
}
