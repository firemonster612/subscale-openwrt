// With a TUN, a peer still reaches PeerAPI when the host firewall rejects TCP input on
// the tunnel: wgengine/netstack's shouldProcessInbound takes TCP to a local address's
// PeerAPI port into netstack, so the host's INPUT rules never see it. Other ports still
// meet the firewall.

package scenario

import (
	_ "embed"
	"fmt"
	"strings"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "peerapi-firewall", nodes: 2, run: bodyRun(peerAPIFirewall)})
}

const tunInputReject = `table inet peerapi_firewall {
	chain input {
		type filter hook input priority 0;
		iifname "ts0" meta l4proto tcp reject with tcp reset
	}
}`

// Prints "200 Hello" for PeerAPI's landing page, else the connection error's name.
//
//go:embed scripts/peer_api_get.py
var peerAPIGet string

func peerAPIFirewall(r scenarioRun) error {
	nodes := r.nodes
	target := nodes[1]
	ports, _, err := peerAPIPorts(r.ctx, r.t, target)
	if err != nil {
		return err
	}
	own, err := target.status(r.ctx)
	if err != nil {
		return err
	}
	firewall := sys.InNetns(r.ctx, target.netns(), "nft", "-f", "-")
	firewall.Stdin = strings.NewReader(tunInputReject)
	if out, err := firewall.CombinedOutput(); err != nil {
		return fail("node1 firewall: %v: %s", err, out)
	}
	for _, ip := range own.Self.TailscaleIPs {
		proto := "peerapi4"
		if strings.Contains(ip, ":") {
			proto = "peerapi6"
		}
		for _, port := range []uint16{ports[proto], 1} {
			out, err := sys.InNetns(r.ctx, nodes[0].netns(), "python3", "-c", peerAPIGet, ip,
				fmt.Sprint(port)).CombinedOutput()
			if err != nil {
				return fail("GET %s port %d: %v: %s", ip, port, err, out)
			}
			name := proto
			if port == 1 {
				name += ".other-port"
			}
			r.record(name, strings.TrimSpace(string(out)))
		}
	}
	return nil
}
