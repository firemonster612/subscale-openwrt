// Exercise read-only commands and endpoints through both implementations' CLIs.

package scenario

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
)

func init() {
	register(scenarioDef{name: "whois-wait", nodes: 2, matrix: matrixPairings, beforeUp: infoBeforeLogin, run: bodyRun(infoCommands)})
}

var infoPaths = []string{"whois?addr=100.64.99.99", "peer-by-id?id=1", "user-profile?id=1", "derpmap", "services", "dns-config",
	"cert-domains", "check-so-mark-in-use", "update/check", "set-gui-visible"}

func infoMissingDaemon(r scenarioRun, n *node) (err error) {
	socket := n.socket()
	hidden := filepath.Join(n.dir, "hidden.sock")
	if err := os.Rename(socket, hidden); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.Rename(hidden, socket)) }()
	for _, command := range [][]string{{"whoami"}, {"whois", "100.64.99.99"}, {"service", "list"}, {"wait", "--timeout=20ms"}} {
		if err := recordCLI(r, n, command...); err != nil {
			return err
		}
	}
	return nil
}
func infoBeforeLogin(r scenarioRun) error {
	n := r.nodes[0]
	if err := infoMissingDaemon(r, n); err != nil {
		return err
	}
	for _, args := range [][]string{{"whoami"}, {"whoami", "--json"}, {"whois", "100.64.99.99"},
		// Long enough for the watch to open under load before the deadline, so both
		// daemons report the bus timeout rather than a race with the status reply.
		{"service", "list"}, {"service", "list", "--json"}, {"wait", "--timeout=2s"},
		{"whois"}, {"whois", "a", "b"}, {"whoami", "extra"}, {"wait", "extra"}, {"service", "list", "extra"}} {
		if err := recordCLI(r, n, args...); err != nil {
			return err
		}
	}
	for _, path := range []string{"derpmap", "services", "dns-config", "cert-domains", "check-so-mark-in-use", "update/check",
		"whois", "whois?addr=bad", "whois?addr=nodekey:bad", "whois?addr=100.64.99.99",
		"peer-by-id", "peer-by-id?id=0", "peer-by-id?id=99999", "user-profile", "user-profile?id=-1", "user-profile?id=99999"} {
		if err := recordAPI(r, n, "GET", path, ""); err != nil {
			return err
		}
	}
	for _, body := range []string{`{"IsVisible":true,"SessionID":"test"}`, `{"IsVisible":false}`, "null", "", `{`, `{"IsVisible":1}`} {
		if err := recordAPI(r, n, "POST", "set-gui-visible", body); err != nil {
			return err
		}
	}
	return nil
}

// Give every implementation the same well-formed control data. Hostinfo reported
// by different binaries is inherently different; replacing it here lets us
// compare full Node JSON without discarding any LocalAPI fields.
func infoMaps(ctx context.Context, t *topology, nodes []*node) ([]*tailcfg.Node, error) {
	all := make([]*tailcfg.Node, len(nodes))
	for i, n := range nodes {
		k, err := n.nodeKey(ctx)
		if err != nil {
			return nil, err
		}
		p := t.control.Node(k).Clone()
		p.Hostinfo = (&tailcfg.Hostinfo{Hostname: n.hostname(), OS: "linux", IPNVersion: "test",
			NetInfo: &tailcfg.NetInfo{PreferredDERP: 1}}).View()
		p.Name = fmt.Sprintf("node%d.info.test.", i)
		p.Endpoints = nil
		p.Online = new(true)
		p.CapMap = tailcfg.NodeCapMap{"example.com/cap": {tailcfg.RawMessage(`{"enabled":true}`)}}
		//lint:ignore SA1019 Exercise the pinned reference's legacy Capabilities-to-CapMap upgrade.
		p.Capabilities = append(p.Capabilities[:0], "legacy-example")
		p.Created = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		if i == 1 {
			p.Tags = []string{"tag:example"}
		}
		all[i] = p
	}
	for i, n := range nodes {
		self, peer := all[i].Clone(), all[1-i].Clone()
		self.CapMap["services/opaque"] = []tailcfg.RawMessage{
			tailcfg.RawMessage(`{"Name":"svc:web","DisplayName":"Café","Addrs":["100.64.0.80"],"Ports":["tcp:80","udp:53"]}`)}
		self.StableTailnetID = "tailnet-test"
		self.CapMap["tailnet-display-name"] = []tailcfg.RawMessage{tailcfg.RawMessage(`"Example tailnet"`)}
		self.CapMap["service-host"] = []tailcfg.RawMessage{tailcfg.RawMessage(`{"svc:web":["100.64.0.80"]}`)}
		rules := append([]tailcfg.FilterRule{}, tailcfg.FilterAllowAll...)
		rules = append(rules, tailcfg.FilterRule{SrcIPs: []string{"*"}, CapGrant: []tailcfg.CapGrant{{
			Dsts:   []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
			CapMap: tailcfg.PeerCapMap{"example.com/access": {tailcfg.RawMessage(`{"write":false}`), tailcfg.RawMessage(`"read"`)}},
		}}})
		if !t.control.AddRawMapResponse(self.Key, &tailcfg.MapResponse{
			Node: self, Peers: []*tailcfg.Node{peer},
			DNSConfig:     &tailcfg.DNSConfig{Proxied: true, Domains: []string{"info.test"}, CertDomains: []string{"z.info.test", "a.info.test"}},
			ClientVersion: &tailcfg.ClientVersion{RunningLatest: true},
			PacketFilter:  rules,
		}) {
			return nil, fmt.Errorf("inject node%d info map", i)
		}
		waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		var last string
		err := sys.WaitFor(waitCtx, func() (bool, error) {
			code, body, err := n.localAPIRequest(waitCtx, "GET", "/localapi/v0/peer-by-id?id="+fmt.Sprint(int64(peer.ID)), "")
			last = fmt.Sprintf("%d %s", code, body)
			return code == 200 && strings.Contains(body, "info.test"), err
		})
		cancel()
		if err != nil {
			return nil, fmt.Errorf("node%d info map: %w; last response %s", i, err, last)
		}
	}
	return all, nil
}

func infoUpdateCheck(r scenarioRun, n *node) error {
	prefs := `{"AutoUpdateSet":{"CheckSet":true},"AutoUpdate":{"Check":false}}`
	if _, err := n.patchPrefs(r.ctx, prefs); err != nil {
		return fmt.Errorf("update prefs: %w", err)
	}
	status, err := n.statusWithoutPeers(r.ctx)
	if err != nil || status.ClientVersion != nil {
		return fmt.Errorf("ClientVersion with Check=false: %s %v", status.raw, err)
	}
	// A build without clientupdate (the router, through c2n) has no update/check route.
	code, body, err := n.localAPIRequest(r.ctx, "GET", "/localapi/v0/update/check", "")
	if err != nil || (code != 200 || body != "{\"RunningLatest\":true}\n") && code != 404 {
		return fmt.Errorf("update/check with Check=false: %d %q %v", code, body, err)
	}
	r.record("update-check-disabled", map[string]any{"version": status.ClientVersion, "code": code, "body": body})
	return nil
}

func infoCommands(r scenarioRun) error {
	nodes := r.nodes
	for _, n := range nodes {
		for _, args := range [][]string{{"service", "list"}, {"service", "list", "--json"}} {
			if err := recordCLI(r, n, args...); err != nil {
				return err
			}
		}
	}
	all, err := infoMaps(r.ctx, r.t, nodes)
	if err != nil {
		return err
	}
	for i, n := range nodes {
		peer := all[1-i]
		ip := peer.Addresses[0].Addr()
		for _, args := range [][]string{
			{"whois", "--json", ip.String()}, {"status", "--json"}, {"status", "--json", "--peers=false"},
		} {
			if err := recordFullCLI(r, n, false, args...); err != nil {
				return err
			}
		}
		for _, args := range [][]string{{"whois", ip.String()}, {"status", "--self=false"},
			{"whois", "--proto=tcp", netip.AddrPortFrom(ip, 1234).String()},
			{"whois", "--proto=udp", peer.Addresses[1].Addr().String()},
			{"whois", peer.Key.String()}, {"whoami"}, {"whoami", "--json"},
			{"wait", "--timeout=2s"}, {"service", "list"}, {"service", "list", "--json"},
			{"whois", "100.64.99.99"}} {
			if err := recordCLI(r, n, args...); err != nil {
				return err
			}
		}
		for _, path := range []string{"whois?addr=" + ip.String(), "peer-by-id?id=" + fmt.Sprint(int64(peer.ID)),
			"whois?addr=" + ip.String() + "&dst_ip=100.64.0.80", "whois?addr=" + ip.String() + "&svc_name=svc:web",
			"whois?addr=" + ip.String() + "&svc_name=svc:missing", "whois?addr=" + ip.String() + "&svc_name=bad", "whois?addr=" + ip.String() + "&dst_ip=bad",
			"peer-by-id?id=" + fmt.Sprint(int64(all[i].ID)), "user-profile?id=" + fmt.Sprint(int64(peer.User)),
			"derpmap", "services", "dns-config", "cert-domains", "check-so-mark-in-use", "update/check"} {
			if err := recordAPI(r, n, "GET", path, ""); err != nil {
				return err
			}
		}
	}
	if !r.t.control.AddRawMapResponse(all[0].Key, &tailcfg.MapResponse{
		ClientVersion: &tailcfg.ClientVersion{LatestVersion: "99.0.0"},
		DNSConfig:     &tailcfg.DNSConfig{CertDomains: []string{"update-check.test"}},
	}) {
		return fmt.Errorf("inject update version")
	}
	if err := sys.WaitFor(r.ctx, func() (bool, error) {
		code, body, err := nodes[0].localAPIRequest(r.ctx, "GET", "/localapi/v0/cert-domains", "")
		return code == 200 && strings.Contains(body, "update-check.test"), err
	}); err != nil {
		return err
	}
	if err := infoUpdateCheck(r, nodes[0]); err != nil {
		return err
	}
	if err := recordCLI(r, nodes[0], "down"); err != nil {
		return err
	}
	if err := recordCLI(r, nodes[0], "wait", "--timeout=20ms"); err != nil {
		return err
	}
	return nil
}
