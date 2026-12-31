// The dns-os steps particular to some modes: split DNS, a slow resolvconf hook,
// a trampled file, an empty DHCP file, and what resolvconf and restorecon saw.

package scenario

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"

	"subscale/harness/sys"
)

// dnsOSEmptyDHCP: DHCP writes the empty file's first contents after up.
func dnsOSEmptyDHCP(c *dnsOSCase) (bool, error) {
	// Delay simulated DHCP on the real clock so DNS setup sees the empty file first.
	time.Sleep(1500 * time.Millisecond)
	return false, os.WriteFile(filepath.Join(c.n.dir, "dns-etc/resolv.conf"), []byte(dnsInitial), 0644)
}

// dnsOSEmptyDown: down cancels the wait for the empty file, which DHCP fills later.
func dnsOSEmptyDown(c *dnsOSCase) (bool, error) {
	if err := c.command("down"); err != nil {
		return true, err
	}
	// Use the real clock to delay the simulated DHCP write until after down.
	time.Sleep(1500 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(c.n.dir, "dns-etc/resolv.conf"), []byte(dnsInitial), 0644); err != nil {
		return true, err
	}
	// Observe DHCP's file through the cancelled DNS retry's real-time window.
	time.Sleep(2 * time.Second)
	return true, c.record("cancelled")
}

// dnsOSTrample replaces the managed file and waits for the daemon to restore it.
func dnsOSTrample(c *dnsOSCase) error {
	// Rename the replacement into place so the compared trample log sees complete contents.
	resolv := filepath.Join(c.n.dir, "dns-etc/resolv.conf")
	replacement := resolv + ".next"
	if err := os.WriteFile(replacement, []byte("nameserver 192.0.2.54\n"), 0o644); err != nil {
		return err
	}
	if err := os.Rename(replacement, resolv); err != nil {
		return err
	}
	if err := c.waitResolv("100.100.100.100"); err != nil {
		return fmt.Errorf("waiting for trample recovery: %w", err)
	}
	return c.record("recovered")
}

// dnsOSSplit pushes a config without a default resolver.
func dnsOSSplit(c *dnsOSCase) error {
	k, err := c.nodeKey()
	if err != nil {
		return err
	}
	// No default resolver: append LAN search domains, and keep the
	// restricted route a match domain rather than a search domain.
	dns := &tailcfg.DNSConfig{Proxied: true, Domains: []string{"example.ts.net"},
		Routes: map[string][]*dnstype.Resolver{"corp.example": {{Addr: "192.0.2.99"}}}}
	if !c.t.control.AddRawMapResponse(k, &tailcfg.MapResponse{DNSConfig: dns}) {
		return fmt.Errorf("inject split DNS config")
	}
	if err := c.waitResolv("search example.ts.net lan.example\n"); err != nil {
		return fmt.Errorf("waiting for base domains: %w", err)
	}
	return c.record("split")
}

// dnsOSSlowHook holds a resolvconf hook while a peer pings the node, queues a
// newer config behind it, then takes the split step.
func dnsOSSlowHook(c *dnsOSCase) error {
	ip, err := c.slowHookPeer()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(c.n.dir, "slow"), nil, 0644); err != nil {
		return err
	}
	k, err := c.nodeKey()
	if err != nil {
		return err
	}
	dns := &tailcfg.DNSConfig{Proxied: true, Domains: []string{"example.ts.net", "slow.example"}, Resolvers: []*dnstype.Resolver{{Addr: "192.0.2.54"}}}
	if !c.t.control.AddRawMapResponse(k, &tailcfg.MapResponse{DNSConfig: dns}) {
		return fmt.Errorf("inject slow DNS config")
	}
	if err := sys.WaitFor(c.wait, func() (bool, error) { _, err := os.Stat(filepath.Join(c.n.dir, "blocked")); return err == nil, nil }); err != nil {
		return err
	}
	probeCtx, stop := context.WithTimeout(c.ctx, 1200*time.Millisecond)
	_, probeErr := sys.InNetns(probeCtx, c.peer.netns(), "ping", "-c", "1", "-W", "1", ip).CombinedOutput()
	stop()
	fmt.Fprintf(c.lines, "peer-ping-during-resolvconf: %t\n", probeErr == nil)
	// Queue a faster update while the old hook still owns the transaction.
	if err := os.Remove(filepath.Join(c.n.dir, "slow")); err != nil {
		return err
	}
	dns.Domains = []string{"example.ts.net", "latest.example"}
	if !c.t.control.AddRawMapResponse(k, &tailcfg.MapResponse{DNSConfig: dns}) {
		return fmt.Errorf("queue DNS config")
	}
	if err := c.waitResolv("latest.example"); err != nil {
		return err
	}
	return dnsOSSplit(c)
}

// slowHookPeer logs a reference peer in and returns the node's address once the
// peer reaches it.
func (c *dnsOSCase) slowHookPeer() (string, error) {
	peer, err := startNode(c.ctx, 1, refPair, c.out)
	if err != nil {
		return "", err
	}
	c.peer = peer
	if err := peer.ready(c.ctx); err != nil {
		return "", err
	}
	_, stderr, code, err := peer.cli(c.ctx, peer.upArgs(c.t.url, 10*time.Second)...)
	if err != nil || code != 0 {
		return "", fmt.Errorf("peer up: %v %s", err, stderr)
	}
	ip, err := c.n.ipv4(c.ctx)
	if err != nil {
		return "", fmt.Errorf("node IP: %v", err)
	}
	if out, err := sys.InNetns(c.ctx, c.peer.netns(), "ping", "-c", "2", "-W", "3", ip).CombinedOutput(); err != nil {
		return "", fmt.Errorf("initial ping: %v %s", err, out)
	}
	return ip, nil
}

func (c *dnsOSCase) nodeKey() (key.NodePublic, error) {
	return c.n.nodeKey(c.ctx)
}

// dnsOSResolvconfCalls records what the resolvconf wrapper was given.
func dnsOSResolvconfCalls(c *dnsOSCase) error {
	data, err := os.ReadFile(filepath.Join(c.n.dir, "submitted"))
	if err != nil {
		return err
	}
	fmt.Fprintf(c.lines, "%s.submitted: %s\n", c.mode.name, jsonText(string(data)))
	data, err = os.ReadFile(filepath.Join(c.n.dir, "commands"))
	if err != nil {
		return err
	}
	// Reconfiguration repeats and an initial Down are harmless. Retain
	// every distinct argument vector, in its first-seen order.
	seen := map[string]bool{}
	for _, cmd := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if !seen[cmd] {
			fmt.Fprintf(c.lines, "%s.command: %s\n", c.mode.name, jsonText(cmd))
			seen[cmd] = true
		}
	}
	return nil
}

// dnsOSRelabel checks that both writes asked restorecon to relabel resolv.conf.
func dnsOSRelabel(c *dnsOSCase) error {
	var data []byte
	if err := sys.WaitFor(c.wait, func() (bool, error) {
		var err error
		data, err = os.ReadFile(filepath.Join(c.n.dir, "labels"))
		return string(data) == "/etc/resolv.conf\n/etc/resolv.conf\n", err
	}); err != nil {
		return err
	}
	if string(data) != "/etc/resolv.conf\n/etc/resolv.conf\n" {
		return fmt.Errorf("relabel calls %q", data)
	}
	fmt.Fprintf(c.lines, "selinux.relabel: %s\n", jsonText(string(data)))
	return nil
}
