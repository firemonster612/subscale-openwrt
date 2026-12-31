package scenario

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
)

// magicDNSBaseNode gives node0 a private resolv.conf whose LAN resolver is the
// bridge, so the base-domain stages see a real OS configuration.
func magicDNSBaseNode(r *scenarioRun, n *node) error {
	if n.index != 0 {
		return nil
	}
	if err := prepareDNSOS(n, dnsOSLAN); err != nil {
		return err
	}
	ip, err := exec.LookPath("ip")
	if err != nil {
		return err
	}
	return os.Symlink(ip, filepath.Join(n.dir, "dns-bin/ip"))
}

func magicDNSBase(r scenarioRun, n *node) error {
	if _, err := r.t.dnsAuthorityAt(answerA(82), "53"); err != nil {
		return err
	}
	nodeKey, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	wait := func(check func() (bool, error)) error {
		waitCtx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
		defer cancel()
		return sys.WaitFor(waitCtx, check)
	}
	for _, stage := range []string{"running", "restarted"} {
		domain := "base-" + stage + ".test"
		response := &tailcfg.MapResponse{DNSConfig: &tailcfg.DNSConfig{Proxied: true,
			Domains: []string{"tail.test", domain}}}
		if stage == "restarted" {
			// Leave our generated resolv.conf and its original backup in place.
			if err := n.kill(); err != nil {
				return err
			}
			if err := n.start(r.ctx, n.impl); err != nil {
				return err
			}
			// Raw map updates suppress testcontrol's automatic first response.
			response.Node = r.t.control.Node(nodeKey).Clone()
		}
		if err := wait(func() (bool, error) {
			return r.t.control.AddRawMapResponse(nodeKey, response), nil
		}); err != nil {
			return fmt.Errorf("install %s base DNS: %w", stage, err)
		}
		if err := wait(func() (bool, error) {
			content, err := os.ReadFile(filepath.Join(n.dir, "dns-etc/resolv.conf"))
			return strings.Contains(string(content), "nameserver 100.100.100.100\n") &&
				strings.Contains(string(content), domain+" lan.example\n"), err
		}); err != nil {
			return fmt.Errorf("wait for %s Quad100 configuration: %w", stage, err)
		}
		lines, err := magicDNSQuery(r.ctx, n, "", "+notcp", [2]string{"base.external.test.", "A"})
		if err != nil {
			return err
		}
		if !strings.Contains(strings.Join(lines, "\n"), "IN A 192.0.2.82") {
			return fmt.Errorf("%s base DNS answer: %v", stage, lines)
		}
		r.record("base-dns."+stage, lines)
	}
	return nil
}
