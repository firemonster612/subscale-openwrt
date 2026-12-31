// Check the per-peer WireGuard counters status reports after traffic.

package scenario

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"tailscale.com/ipn/ipnstate"
)

var statusTraffic = regexp.MustCompile(`, tx [1-9]\d* rx [1-9]\d*$`)

// observeTraffic checks that each node's status reports the other's traffic: nonzero
// RxBytes and TxBytes, a LastHandshake and a LastWrite in JSON, and "tx N rx M" on its
// text line. Byte counts and times vary between runs, so the transcript records which
// are set, and InEngine, which wgengine sets for the peers wireguard-go holds.
func observeTraffic(r scenarioRun) error {
	for i, n := range r.nodes {
		raw, stderr, code, err := n.cli(r.ctx, "status", "--json")
		if err != nil || code != 0 {
			return fail("node%d status --json: exit %d, %v: %s", n.index, code, err, stderr)
		}
		var st ipnstate.Status
		if err := json.Unmarshal([]byte(raw), &st); err != nil {
			return fail("node%d invalid status JSON: %v", n.index, err)
		}
		var peer *ipnstate.PeerStatus
		for _, p := range st.Peer {
			if p.HostName == r.nodes[1-i].hostname() {
				peer = p
			}
		}
		if peer == nil {
			return fail("node%d status lacks node%d", n.index, r.nodes[1-i].index)
		}
		text, stderr, code, err := n.cli(r.ctx, "status")
		if err != nil || code != 0 {
			return fail("node%d status: exit %d, %v: %s", n.index, code, err, stderr)
		}
		line := ""
		for _, l := range strings.Split(text, "\n") {
			if strings.HasPrefix(l, r.addresses[1-i]+" ") {
				line = strings.TrimSpace(l)
			}
		}
		seen := map[string]bool{
			"RxBytes":       peer.RxBytes > 0,
			"TxBytes":       peer.TxBytes > 0,
			"LastHandshake": !peer.LastHandshake.IsZero(),
			"LastWrite":     !peer.LastWrite.IsZero(),
			"text tx rx":    statusTraffic.MatchString(line),
		}
		for field, ok := range seen {
			if !ok {
				return fail("node%d status lacks %s for node%d after traffic: %+v %q", n.index, field,
					r.nodes[1-i].index, peer, line)
			}
		}
		seen["InEngine"] = peer.InEngine
		r.record(fmt.Sprintf("node%d.status-traffic", n.index), seen)
	}
	return nil
}
