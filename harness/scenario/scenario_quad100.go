// Compare Quad100 TCP DNS and HTTP through real host sockets.

package scenario

import (
	_ "embed"
	"fmt"
	"strings"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
)

func init() {
	register(scenarioDef{name: "quad100-tcp", nodes: 1, setup: quad100Setup, acceptDNS: true, run: bodyRun(quad100Body(false))},
		scenarioDef{name: "omit-quad100-tcp", nodes: 1, byName: true, run: bodyRun(quad100Body(true))},
		scenarioDef{name: "omit-webclient-quad100", nodes: 1, byName: true, setup: magicDNSSetup, run: bodyRun(quad100Body(false))})
}

func quad100Setup(r *scenarioRun) error {
	if err := magicDNSSetup(r); err != nil {
		return err
	}
	r.t.control.ModifyFirstMapResponse = func(res *tailcfg.MapResponse, req *tailcfg.MapRequest) {
		caps := tailcfg.NodeCapMap{"magicdns-aaaa": {}, "disable-web-client": {}}
		r.t.control.SetNodeCapMap(req.NodeKey, caps)
		res.Node.CapMap = caps
	}
	return nil
}

func quad100Body(omitted bool) func(scenarioRun) error {
	return func(r scenarioRun) error { return quad100TCP(r, r.nodes[0], omitted) }
}

func quad100TCP(r scenarioRun, n *node, omitted bool) error {
	if !omitted {
		for _, server := range []string{"100.100.100.100", "fd7a:115c:a1e0::53"} {
			for _, q := range [][2]string{{"node0.tail.test", "A"}, {"node0.tail.test", "AAAA"}, {"external.test", "A"}, {"large.external.test", "A"}} {
				lines, err := magicDNSQuery(r.ctx, n, server, "+tcp", q)
				if err != nil {
					return err
				}
				r.record(server+"."+q[0]+"."+q[1], lines)
			}
		}
	}
	out, err := sys.InNetns(r.ctx, n.netns(), "python3", "-c", quad100HTTPProbe, fmt.Sprint(omitted)).CombinedOutput()
	if err != nil {
		return fmt.Errorf("Quad100 TCP: %w: %s", err, out)
	}
	r.record("tcp", strings.Split(strings.TrimSpace(string(out)), "\n"))
	return nil
}

//go:embed scripts/quad100_http_probe.py
var quad100HTTPProbe string
