package scenario

import (
	"fmt"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
)

func init() {
	register(scenarioDef{name: "health-dns-forward", nodes: 1, acceptDNS: true,
		setup: healthForwardSetup, run: bodyRun(healthForward)})
}

func healthForwardSetup(r *scenarioRun) error {
	addr, err := r.t.serveDNS("15353", func(m *dnsmessage.Message, _ bool) bool {
		return m.Questions[0].Name.String() == "recovered.external.test."
	})
	if err != nil {
		return err
	}
	r.t.control.DNSConfig = &tailcfg.DNSConfig{Proxied: true, Domains: []string{"example.ts.net"},
		Resolvers: []*dnstype.Resolver{{Addr: addr}}}
	return nil
}

func healthForward(r scenarioRun) error {
	n := r.nodes[0]
	k, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	p := healthProbe{r, n, k}
	if err := p.expectWithin("forwarder-unreachable", 32*time.Second, func() error {
		_, _, code, err := n.cli(r.ctx, "dns", "query", "silent.external.test")
		if err != nil || code == 0 {
			return fmt.Errorf("silent resolver: exit %d: %v", code, err)
		}
		return nil
	}, "dns-forward-failing"); err != nil {
		return err
	}
	return p.expect("forwarder-recovered", func() error {
		_, _, code, err := n.cli(r.ctx, "dns", "query", "recovered.external.test")
		if err != nil || code != 0 {
			return fmt.Errorf("recovered resolver: exit %d: %v", code, err)
		}
		return nil
	})
}
