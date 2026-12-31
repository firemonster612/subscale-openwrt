// Compare conn25 configuration, PeerAPI grants, and transit IP registration.

package scenario

import (
	"context"
	"fmt"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

const conn25StatePath = "/conn25/state"
const conn25TransitPath = "/v0/connector/transit-ip"

type conn25TrafficCheck func(scenarioRun, [2]key.NodePublic, string) error

func init() {
	def := scenarioDef{name: "conn25", nodes: 2, setup: conn25Setup, acceptDNS: true,
		prepareNode: prepareExitDNSNode, upArgs: conn25UpArgs,
		run: bodyRun(withAddresses(func(r scenarioRun) error {
			return conn25Scenario(r, conn25TrafficRecovery)
		}))}
	register(def)
	def.name, def.byName = "conn25-expiry", true
	def.run = bodyRun(withAddresses(func(r scenarioRun) error {
		return conn25Scenario(r, conn25ExpireFlows)
	}))
	register(def)
}

func conn25Setup(r *scenarioRun) error {
	if err := appcSetup(r); err != nil {
		return err
	}
	r.t.control.TagOwners = map[string][]string{"tag:connector": nil}
	return nil
}

func conn25UpArgs(r *scenarioRun, n *node) ([]string, error) {
	if n == r.nodes[1] {
		return []string{"--advertise-tags=tag:connector"}, nil
	}
	return nil, nil
}

func conn25Scenario(r scenarioRun, check conn25TrafficCheck) error {
	var keys [2]key.NodePublic
	for i, n := range r.nodes {
		var err error
		keys[i], err = n.nodeKey(r.ctx)
		if err != nil {
			return err
		}
		if err := conn25State(r, i, keys[i], "unconfigured", `{"configured":false}`); err != nil {
			return err
		}
	}
	if _, err := r.nodes[1].patchPrefs(r.ctx, `{"AppConnector":{"Advertise":true},"AppConnectorSet":true}`); err != nil {
		return err
	}
	ports, _, err := peerAPIPorts(r.ctx, r.t, r.nodes[1])
	if err != nil {
		return err
	}
	host := fmt.Sprintf("http://%s:%d", r.addresses[1], ports["peerapi4"])
	if err := conn25Peer(r, host, conn25PeerCase{
		"unconfigured", "POST", conn25TransitPath, "{}", "conn25 not configured\n", 503}); err != nil {
		return err
	}

	caps := tailcfg.NodeCapMap{
		"tailscale.com/app-connectors-experimental": {
			`{"name":"example","domains":["External.test","*.example.test"],"connectors":["tag:connector"]}`,
			`{"name":"unavailable","domains":["unused.test"],"connectors":["tag:unavailable"]}`,
		},
		"tailscale.com/app-connectors-experimental-ippools": {
			`{"v4MagicIPPool":["198.19.0.1-198.19.0.4","198.19.0.3-198.19.0.5"],` +
				`"v4TransitIPPool":["198.18.0.1-198.18.0.4"],` +
				`"v6MagicIPPool":["fd00:1::-fd00:1::ffff:ffff:ffff:ffff"],` +
				`"v6TransitIPPool":["fe80:25::1-fe80:25::2"]}`,
		},
	}
	const configured = `"configured":true,"client":{"ipPoolStats":{` +
		`"ipv4MagicIPsInUse":0,"ipv4MagicIPsCapacity":5,` +
		`"ipv6MagicIPsInUse":0,"ipv6MagicIPsCapacity":9223372036854775807,` +
		`"ipv4TransitIPsInUse":0,"ipv4TransitIPsCapacity":4,` +
		`"ipv6TransitIPsInUse":0,"ipv6TransitIPsCapacity":2}}`
	for i, k := range keys {
		r.t.control.SetNodeCapMap(k, caps)
		if err := conn25State(r, i, k, "configured", "{"+configured+"}"); err != nil {
			return err
		}
	}

	if err := conn25Registration(r, host, keys[1]); err != nil {
		return err
	}
	want := fmt.Sprintf(`{%s,"connector":{"peers":[{"clientIP":%q,"apps":[{"app":"example",`+
		`"addresses":[{"destinationIP":"192.0.2.80","transitIP":"198.18.0.2"}]}]}]}}`,
		configured, r.addresses[0])
	if err := conn25State(r, 1, keys[1], "registered", want); err != nil {
		return err
	}
	return conn25ClientDNS(r, keys, host, check)
}

func conn25State(r scenarioRun, index int, k key.NodePublic, phase, want string) error {
	ctx, cancel := context.WithTimeout(r.ctx, 12*time.Second)
	defer cancel()
	n := r.nodes[index]
	var code int
	var body string
	err := sys.WaitFor(ctx, func() (bool, error) {
		var err error
		code, body, err = n.localAPIRequest(ctx, "GET", "/localapi/v0"+conn25StatePath, "")
		return err == nil && code == 200 && body == want+"\n", nil
	})
	if err != nil {
		return fail("conn25 %s node%d LocalAPI: got %d %q, want %s", phase, index, code, body, want)
	}
	msg, err := c2nSend(ctx, r.t, k, c2nCase{method: "GET", target: conn25StatePath})
	if err != nil {
		return err
	}
	if msg["status"] != 200 || msg["body"] != want+"\n" {
		return fail("conn25 %s node%d c2n: got %v, want %s", phase, index, msg, want)
	}
	label := fmt.Sprintf("%s node%d", phase, index)
	r.record(label+" LocalAPI", body)
	r.record(label+" c2n", msg)
	return nil
}

func conn25Registration(r scenarioRun, host string, connector key.NodePublic) error {
	const request = `{"transitIPs":[{"transitIP":"198.18.0.2","destinationIP":"192.0.2.80","app":"example"}]}`
	const denied = `{"transitIPs":[{"code":6,"message":"You do not have permission to use this App"}]}`
	const dnsPath = "/dns-query?q=external.test&app=example"
	if err := conn25RestrictDNS(r, connector); err != nil {
		return err
	}
	for _, tc := range []conn25PeerCase{
		{"wrong method", "GET", conn25TransitPath, "", "Method should be POST\n", 405},
		{"registration without grant", "POST", conn25TransitPath, request, denied, 200},
		{"DNS without grant", "GET", dnsPath, "", "DNS access denied\n", 403},
	} {
		if err := conn25Peer(r, host, tc); err != nil {
			return err
		}
	}
	r.t.control.SetGlobalAppCaps(tailcfg.PeerCapMap{"tailscale.com/cap/conn25/example": nil})
	if err := conn25RestrictDNS(r, connector); err != nil {
		return err
	}
	const batch = `{"transitIPs":[{"transitIP":"198.18.0.2","destinationIP":"192.0.2.80","app":"example"},` +
		`{"transitIP":"::ffff:198.18.0.2","destinationIP":"192.0.2.81","app":"example"},` +
		`{"transitIP":"198.18.0.9","destinationIP":"192.0.2.81","app":"example"},` +
		`{"transitIP":"198.18.0.3","destinationIP":"192.0.2.81","app":"other"}]}`
	const registered = `{"transitIPs":[{},{"code":2,"message":"Duplicate transit address in ConnectorTransitIPRequest"},` +
		`{"code":7,"message":"The transit address is not in a configured transit IP pool"},` +
		`{"code":6,"message":"You do not have permission to use this App"}]}`
	if err := conn25Peer(r, host, conn25PeerCase{"register", "POST", conn25TransitPath, batch, registered, 200}); err != nil {
		return err
	}
	if err := conn25Peer(r, host, conn25PeerCase{
		"DNS with grant", "GET", dnsPath, "", "[\"192.0.2.80\"]\n", 200}); err != nil {
		return err
	}
	return conn25Peer(r, host, conn25PeerCase{"DNS outside app domains", "GET",
		"/dns-query?q=outside.test&app=example", "", "{\"Error\":\"DNS RCode = RCodeRefused\"}\n", 200})
}

// Limit the default ACL to tailnet traffic so legacy connector DNS cannot
// authorize the test queries through its separate autogroup:internet check.
func conn25RestrictDNS(r scenarioRun, connector key.NodePublic) error {
	res, err := r.t.control.MapResponse(&tailcfg.MapRequest{NodeKey: connector})
	if err != nil {
		return err
	}
	res.PacketFilter[0].DstPorts = []tailcfg.NetPortRange{
		{IP: "100.64.0.0/10", Ports: tailcfg.PortRangeAny},
		{IP: "fd7a:115c:a1e0::/48", Ports: tailcfg.PortRangeAny},
	}
	if !r.t.control.AddRawMapResponse(connector, &tailcfg.MapResponse{PacketFilter: res.PacketFilter}) {
		return fail("conn25: install tailnet-only ACL")
	}
	return nil
}

type conn25PeerCase struct {
	name, method, path, request, reply string
	code                               int
}

func conn25Peer(r scenarioRun, host string, tc conn25PeerCase) error {
	ctx, cancel := context.WithTimeout(r.ctx, 12*time.Second)
	defer cancel()
	args := []string{"curl", "-sS", "--max-time", "3", "-w", "\n%{http_code}", "-X", tc.method, host + tc.path}
	if tc.request != "" {
		args = append(args, "-H", "Content-Type: application/json", "--data-binary", tc.request)
	}
	suffix := fmt.Sprintf("\n%d", tc.code)
	var out []byte
	err := sys.WaitFor(ctx, func() (bool, error) {
		response, err := sys.InNetns(ctx, r.nodes[0].netns(), args...).CombinedOutput()
		if ctx.Err() == nil {
			out = response
		}
		return err == nil && string(response) == tc.reply+suffix, nil
	})
	if err != nil {
		return fail("conn25 %s: got %q, want %d %q", tc.name, out, tc.code, tc.reply)
	}
	r.record(tc.name, map[string]any{"method": tc.method, "path": tc.path, "request": tc.request,
		"status": tc.code, "body": strings.TrimSuffix(string(out), suffix)})
	return nil
}
