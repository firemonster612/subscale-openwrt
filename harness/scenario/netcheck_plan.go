// The daemon's netcheck probe plan: a region listed by HostName alone and a region
// whose first node never answers both get a latency, and the home DERP follows them.

package scenario

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"subscale/harness/sys"
)

const (
	planHostRegion  = 901 // its node has a HostName and no address
	planRetryRegion = 902 // its first node never answers, its second does
	planHost        = "stun-plan.subscale.test"
	planDeadIP      = "10.99.0.254" // on the bridge's subnet, owned by nobody
)

func init() {
	register(scenarioDef{name: "netcheck-plan", nodes: 2, setup: netcheckPlanMap,
		prepareNode: netcheckPlanHosts, run: bodyRun(netcheckPlan)})
}

// netcheckPlanMap adds both regions before the daemon starts, so its first round is
// a full one, and scores the retry region fastest.
func netcheckPlanMap(r *scenarioRun) error {
	dm := r.t.control.DERPMap.Clone()
	relay := func(name string, region tailcfg.DERPRegionID, host, ip string) *tailcfg.DERPNode {
		n := *dm.Regions[1].Nodes[0]
		n.Name, n.RegionID, n.HostName, n.IPv4, n.STUNTestIP = name, region, host, ip, ""
		return &n
	}
	dm.Regions[planHostRegion] = &tailcfg.DERPRegion{RegionID: planHostRegion, RegionCode: "hostname",
		Nodes: []*tailcfg.DERPNode{relay("plan-host", planHostRegion, planHost, "")}}
	dm.Regions[planRetryRegion] = &tailcfg.DERPRegion{RegionID: planRetryRegion, RegionCode: "retry",
		Nodes: []*tailcfg.DERPNode{relay("plan-dead", planRetryRegion, planDeadIP, planDeadIP),
			relay("plan-live", planRetryRegion, bridgeIP, bridgeIP)}}
	dm.HomeParams = &tailcfg.DERPHomeParams{RegionScore: map[tailcfg.DERPRegionID]float64{planRetryRegion: 0.001}}
	r.t.control.DERPMap = dm
	return nil
}

// netcheckPlanHosts gives the daemon a hosts file that names the hostname-only node.
func netcheckPlanHosts(r *scenarioRun, n *node) error {
	hosts := filepath.Join(n.dir, "netcheck-plan-hosts")
	if err := os.WriteFile(hosts, []byte(bridgeIP+" "+planHost+"\n"), 0o644); err != nil {
		return err
	}
	n.launcher = []string{"unshare", "--mount", "sh", "-ec", `mount --bind "$1" /etc/hosts; shift; exec "$@"`, "sh", hosts}
	return nil
}

func netcheckPlan(r scenarioRun) error {
	keys := make([]key.NodePublic, len(r.nodes))
	for i, n := range r.nodes {
		var err error
		if keys[i], err = n.nodeKey(r.ctx); err != nil {
			return err
		}
	}
	if err := netcheckPlanHome(r, keys, "full", planRetryRegion); err != nil {
		return err
	}
	if err := netcheckPortal(r); err != nil {
		return err
	}
	hosts := netcheckPortalHosts + bridgeIP + " " + planHost + "\n"
	out, stderr, err := netcheckWithHosts(r, r.nodes[0], hosts, "--verbose")
	if err != nil {
		return fmt.Errorf("verbose netcheck plan: %s %s: %w", out, stderr, err)
	}
	if err := netcheckVerbose(r, stderr); err != nil {
		return err
	}
	// An incremental round after the map changes: the old home gets four tries.
	dm := r.t.control.DERPMap.Clone()
	dm.HomeParams = &tailcfg.DERPHomeParams{RegionScore: map[tailcfg.DERPRegionID]float64{
		planHostRegion: 0.001, planRetryRegion: 1000}}
	r.t.control.DERPMap = dm
	for _, k := range keys {
		if !r.t.control.AddRawMapResponse(k, &tailcfg.MapResponse{DERPMap: dm}) {
			return fmt.Errorf("inject rescored DERP map")
		}
	}
	return netcheckPlanHome(r, keys, "incremental", planHostRegion)
}

// netcheckPlanHome waits for the NetInfo each daemon reports to control to name home and
// carry a latency for every region.
func netcheckPlanHome(r scenarioRun, keys []key.NodePublic, round string, home tailcfg.DERPRegionID) error {
	want := []string{"1-v4", "901-v4", "902-v4"}
	for i, k := range keys {
		seen := "no NetInfo"
		ctx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
		err := sys.WaitFor(ctx, func() (bool, error) {
			info := r.t.control.Node(k).Hostinfo.NetInfo()
			if !info.Valid() {
				return false, nil
			}
			latency := slices.Sorted(maps.Keys(info.DERPLatency().AsMap()))
			seen = fmt.Sprintf("home %d, latencies %v", info.PreferredDERP(), latency)
			return info.PreferredDERP() == home && slices.Equal(latency, want), nil
		})
		cancel()
		if err != nil {
			return fail("node %d, %s round: want home %d with latencies %v; saw %s", i, round, home, want, seen)
		}
		r.record("netcheck-plan", map[string]any{"node": i, "round": round, "home": home, "latencies": want})
	}
	return nil
}
