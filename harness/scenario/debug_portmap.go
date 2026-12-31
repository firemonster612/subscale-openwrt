// Exercise the independent portmapper against PMP, PCP and UPnP gateways.

package scenario

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"

	"subscale/harness/sys"
)

func debugPortmap(r scenarioRun) error {
	n := r.nodes[0]
	gateway, err := net.ListenPacket("udp4", bridgeIP+":5351")
	if err != nil {
		return err
	}
	defer gateway.Close()
	go serveDebugPXP(gateway)
	n.env = append(n.env, "TS_DISABLE_PORTMAPPER=0")
	if err := n.restart(r.ctx, n.impl); err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	if err := sys.WaitFor(wait, func() (bool, error) { s, err := n.status(wait); return err == nil && s.BackendState == "Running", err }); err != nil {
		return err
	}
	if err := debugUPnPFixture(r.t); err != nil {
		return err
	}
	nodeKey, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	self := debugSelfNode(r.t, nodeKey)
	delete(self.CapMap, nodecap.DisableUPnP)
	if !r.t.control.AddRawMapResponse(nodeKey, &tailcfg.MapResponse{Node: self}) {
		return fmt.Errorf("enable UPnP")
	}
	if err := sys.WaitFor(wait, func() (bool, error) {
		_, body, err := n.localAPIRequest(wait, "POST", "/localapi/v0/debug?action=control-knobs", "")
		return !strings.Contains(body, `"DisableUPnP":true`), err
	}); err != nil {
		return err
	}
	if err := debugPortmapOptions(r, n); err != nil {
		return err
	}
	for index, protocol := range []string{"pmp", "pcp", "upnp", "upnp"} {
		logHTTP := index != 3
		out, stderr, code, err := n.cli(r.ctx, "debug", "portmap", "--type="+protocol,
			fmt.Sprintf("--log-http=%t", logHTTP), "--duration=0",
			"--gateway-addr="+bridgeIP, "--self-addr=10.99.0.10")
		if err != nil {
			return err
		}
		out = regexp.MustCompile(`((?:now=|renewAfter:|goodUntil:))[0-9]+`).ReplaceAllString(out, "${1}<time>")
		out = regexp.MustCompile(`nonce:[0-9a-f]+`).ReplaceAllString(out, "nonce:<nonce>")
		r.record("debug.portmap-enabled", map[string]any{"protocol": protocol, "logHTTP": logHTTP, "stdout": out, "stderr": stderr, "exit": code})
		if code != 0 || !strings.Contains(out, "cb: mapping: 203.0.113.1:40000\n") {
			return fmt.Errorf("%s mapping not obtained: exit %d, stderr %q, stdout %q", protocol, code, stderr, out)
		}
		if protocol == "upnp" && (strings.Contains(out, "request[1]: GET ") != logHTTP ||
			strings.Contains(out, "response[1]: 200 body=\"<root ") != logHTTP) {
			return fmt.Errorf("unexpected UPnP HTTP tracing with --log-http=%t: %s", logHTTP, out)
		}
	}
	if err := overlappingPortmap(r, n); err != nil {
		return err
	}
	if err := upnpFaultMetrics(r, n); err != nil {
		return err
	}
	out, stderr, code, err := n.cli(r.ctx, "debug", "portmap", "--gateway-addr=::1", "--self-addr=::1", "--type=pmp")
	if err != nil || code != 0 || !strings.Contains(out, "no portmapping services available") {
		return fmt.Errorf("portmap IPv6 override: exit %d, stderr %q, stdout %q, %v", code, stderr, out, err)
	}
	r.record("debug.portmap-ipv6", out)
	if err := sys.IP(r.ctx, "-n", n.netns(), "route", "del", "default"); err != nil {
		return err
	}
	out, stderr, code, err = n.cli(r.ctx, "debug", "portmap", "--duration=1s")
	if err != nil || code != 0 || !strings.HasPrefix(out, "no gateway or self IP; interfaces.State{") {
		return fmt.Errorf("portmap without gateway: exit %d, stderr %q, stdout %q, %v", code, stderr, out, err)
	}
	r.record("debug.portmap-no-gateway", out)
	return nil
}

func upnpFaultMetrics(r scenarioRun, n *node) error {
	const meta = "portmap_upnp_updated_meta"
	const fault = "portmap_upnp_errors_with_code_725"
	before, err := scrapeCounters(r.ctx, n, meta)
	if err != nil {
		return err
	}
	out, stderr, code, err := n.cli(r.ctx, "debug", "portmap", "--type=upnp", "--duration=0",
		"--gateway-addr="+bridgeIP, "--self-addr=10.99.0.11")
	if err != nil || code != 0 || !strings.Contains(out, "cb: mapping: 203.0.113.1:40000\n") {
		return fmt.Errorf("UPnP permanent lease retry: exit %d, stderr %q, stdout %q, %v", code, stderr, out, err)
	}
	after, err := scrapeCounters(r.ctx, n, meta, fault)
	if err != nil {
		return err
	}
	if after[0] <= before[0] || after[1] != 1 {
		return fmt.Errorf("UPnP probe added %d metadata evaluations and counted %d faults", after[0]-before[0], after[1])
	}
	return recordClientMetrics(r, n, "upnp-fault", func(name string) bool { return name == fault })
}

func serveDebugPXP(gateway net.PacketConn) {
	var request [128]byte
	for {
		count, from, err := gateway.ReadFrom(request[:])
		if err != nil {
			return
		}
		if count >= 24 && request[0] == 2 {
			response := make([]byte, count)
			response[0], response[1] = 2, request[1]|128
			binary.BigEndian.PutUint32(response[8:12], 123)
			if count >= 60 && request[1] == 1 {
				copy(response[4:8], request[4:8])
				copy(response[24:42], request[24:42])
				binary.BigEndian.PutUint16(response[42:44], 40000)
				response[54], response[55] = 255, 255
				copy(response[56:60], net.ParseIP("203.0.113.1").To4())
			}
			_, _ = gateway.WriteTo(response, from)
			continue
		}
		if count < 2 || request[0] != 0 {
			continue
		}
		response := make([]byte, 12)
		response[1] = request[1] | 128
		binary.BigEndian.PutUint32(response[4:8], 123)
		if request[1] == 0 {
			copy(response[8:], net.ParseIP("203.0.113.1").To4())
		} else if count == 12 {
			response = append(response, make([]byte, 4)...)
			copy(response[8:10], request[4:6])
			binary.BigEndian.PutUint16(response[10:12], 40000)
			copy(response[12:16], request[8:12])
		} else {
			continue
		}
		_, _ = gateway.WriteTo(response, from)
	}
}

func overlappingPortmap(r scenarioRun, n *node) error {
	type observation struct {
		out, stderr string
		exit        int
		err         error
	}
	protocols := []string{"pmp", "pcp"}
	results := make([]chan observation, len(protocols))
	start := make(chan struct{})
	for i, protocol := range protocols {
		results[i] = make(chan observation, 1)
		go func() {
			<-start
			out, stderr, exit, err := n.cli(r.ctx, "debug", "portmap", "--type="+protocol,
				"--gateway-addr="+bridgeIP, "--self-addr=10.99.0.10")
			results[i] <- observation{out, stderr, exit, err}
		}()
	}
	close(start)
	for i, protocol := range protocols {
		got := <-results[i]
		if got.err != nil || got.exit != 0 || !strings.Contains(got.out, "cb: mapping: 203.0.113.1:40000\n") ||
			!strings.Contains(got.out, "releasing "+protocol+" mapping") {
			return fmt.Errorf("overlapping %s diagnostic: exit %d, stdout %q, stderr %q, %v",
				protocol, got.exit, got.out, got.stderr, got.err)
		}
		r.record("debug.portmap-overlap", protocol)
	}
	return nil
}

func debugPortmapOptions(r scenarioRun, n *node) error {
	for _, args := range [][]string{
		{"--gateway-addr=10.99.0.1"},
		{"--gateway-addr=invalid", "--self-addr=10.99.0.10"},
		{"--gateway-addr=10.99.0.1", "--self-addr=10.99.00.10"},
		{"--type=invalid"},
	} {
		out, stderr, code, err := n.cli(r.ctx, append([]string{"debug", "portmap"}, args...)...)
		if err != nil || code != 1 {
			return fmt.Errorf("debug portmap %v: exit %d, stderr %q, stdout %q, %v", args, code, stderr, out, err)
		}
		r.record("debug.portmap-invalid", map[string]any{"args": args, "stderr": stderr})
	}
	for _, duration := range []string{"", "12", "2d", "1\"s"} {
		code, body, err := n.localAPIRequest(r.ctx, "GET", "/localapi/v0/debug-portmap?duration="+url.QueryEscape(duration), "")
		if err != nil || code != 400 {
			return fmt.Errorf("debug-portmap duration %q: HTTP %d %q %v", duration, code, body, err)
		}
		r.record("debug.portmap-duration", map[string]any{"duration": duration, "body": body})
	}
	return nil
}
