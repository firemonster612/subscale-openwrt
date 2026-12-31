// Prove SOCKS5 UDP ASSOCIATE reaches tailnet peers, the kernel network and an exit node.

package scenario

import (
	_ "embed"
	"fmt"
	"net"
	"strings"
	"subscale/harness/sys"
)

func proxyUDP(r scenarioRun, a, b *node, exitNS string) error {
	ns, host, kind := b.netns(), "0.0.0.0", "tailnet"
	if exitNS != "" {
		ns, host, kind = exitNS, internetIP, "exit"
	}
	address, closeServer, err := udpForwardListen(r.ctx, ns, net.JoinHostPort(host, "0"), "echo")
	if err != nil {
		return err
	}
	defer closeServer()
	_, port, _ := net.SplitHostPort(address)
	hosts := []string{internetIP}
	if exitNS == "" {
		st, err := b.status(r.ctx)
		if err != nil {
			return err
		}
		hosts = append(st.Self.TailscaleIPs, "node0.tail.test")
	}
	for _, host := range hosts {
		out, err := sys.InNetns(r.ctx, a.netns(), "python3", "-c", proxySOCKSHelpers+proxyUDPProbe, host, port).CombinedOutput()
		if err != nil {
			return fail("SOCKS5 UDP %s: %v: %s", host, err, out)
		}
		r.record(fmt.Sprintf("udp.%s.%s", kind, host), strings.TrimSpace(string(out)))
	}
	return nil
}

//go:embed scripts/proxy_udp_probe.py
var proxyUDPProbe string
