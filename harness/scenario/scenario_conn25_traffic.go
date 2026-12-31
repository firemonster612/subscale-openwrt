// Exercise TCP and UDP over DNS-assigned addresses through the connector.

package scenario

import (
	"context"
	_ "embed"
	"fmt"
	"strconv"
	"strings"
	"time"

	"subscale/harness/sys"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

const conn25Probe = `
import socket, sys
destination, port, transport, source_port, expected = sys.argv[1:]
family = socket.AF_INET6 if ':' in destination else socket.AF_INET
kind = socket.SOCK_STREAM if transport == 'tcp' else socket.SOCK_DGRAM
with socket.socket(family, kind) as s:
    s.settimeout(2)
    if source_port != '0':
        s.bind(('::' if family == socket.AF_INET6 else '0.0.0.0', int(source_port)))
    s.connect((destination, int(port)))
    s.sendall(b'conn25')
    reply = s.recv(64)
    assert reply == expected.encode() + b':conn25', reply
`

//go:embed scripts/conn25_backend.py
var conn25Backend string

func conn25Traffic(r scenarioRun, keys [2]key.NodePublic, check conn25TrafficCheck) error {
	connector := r.nodes[1]
	for _, address := range []string{"192.0.2.90/32", "192.0.2.91/32", "2001:db8::90/128"} {
		if err := sys.IP(r.ctx, "-n", connector.netns(), "addr", "add", address, "dev", "lo"); err != nil {
			return err
		}
	}
	port, _, stop, err := startReady(sys.InNetns(r.ctx, connector.netns(), "python3", "-I", "-u", "-c", conn25Backend))
	if err != nil {
		return err
	}
	defer stop()
	for _, address := range []string{"198.19.0.1", "fd00:1::"} {
		for _, protocol := range []string{"tcp", "udp"} {
			probe := conn25Exchange{address: address, port: port, protocol: protocol, reply: "backend"}
			if err := probe.run(r, 10*time.Second); err != nil {
				return err
			}
			r.record(fmt.Sprintf("conn25 %s %s", protocol, address), "backend:conn25")
		}
	}
	const countField = `"activeFlowCount":`
	if err := conn25WaitState(r, 0, 5*time.Second, func(body string) bool {
		return strings.Count(body, countField) == 2 && !strings.Contains(body, countField+"0")
	}); err != nil {
		return err
	}
	r.record("conn25 addresses with active flows", 2)
	return check(r, keys, port)
}

func conn25TrafficRecovery(r scenarioRun, keys [2]key.NodePublic, port string) error {
	if err := conn25UnknownMagic(r); err != nil {
		return err
	}
	if err := conn25Recovery(r, keys[1], port); err != nil {
		return err
	}
	return conn25WithdrawRoutes(r, keys[0])
}

type conn25Exchange struct {
	address, port, protocol, reply string
	sourcePort                     int
}

func (p conn25Exchange) run(r scenarioRun, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(r.ctx, timeout)
	defer cancel()
	var last string
	err := sys.WaitFor(ctx, func() (bool, error) {
		out, err := sys.InNetns(ctx, r.nodes[0].netns(), "python3", "-I", "-c", conn25Probe,
			p.address, p.port, p.protocol, strconv.Itoa(p.sourcePort), p.reply).CombinedOutput()
		if ctx.Err() == nil {
			last = strings.TrimSpace(string(out))
		}
		return err == nil, nil
	})
	if err != nil {
		return fail("conn25 %s to %s: %v: %s", p.protocol, p.address, err, last)
	}
	return nil
}

func conn25Recovery(r scenarioRun, connectorKey key.NodePublic, port string) error {
	connector := r.nodes[1]
	if err := connector.restart(r.ctx, connector.impl); err != nil {
		return err
	}
	// The raw ACL and DNS updates disabled automatic maps for this node.
	ctx, cancel := context.WithTimeout(r.ctx, 12*time.Second)
	defer cancel()
	if err := sys.WaitFor(ctx, func() (bool, error) {
		full, err := r.t.control.MapResponse(&tailcfg.MapRequest{NodeKey: connectorKey})
		if full == nil || err != nil {
			return false, err
		}
		return r.t.control.AddRawMapResponse(connectorKey, full), nil
	}); err != nil {
		return fail("conn25 reconnect control map: %v", err)
	}
	if err := r.waitRunning(connector); err != nil {
		return err
	}
	if err := conn25WaitState(r, 1, 12*time.Second, func(body string) bool {
		return strings.Contains(body, `"configured":true`) && !strings.Contains(body, `"connector":`)
	}); err != nil {
		return err
	}
	// A fresh session from the restarted connector also proves that the
	// stale transit mapping is the only thing blocking app packets.
	if out, err := sys.InNetns(ctx, connector.netns(), "ping", "-c", "3", "-W", "2",
		r.addresses[0]).CombinedOutput(); err != nil {
		return fail("conn25 restarted connector ping: %v: %s", err, out)
	}
	for _, pair := range [][2]string{{"198.19.0.1", "198.18.0.1"}, {"fd00:1::", "fe80:25::1"}} {
		probe := conn25Exchange{address: pair[0], port: port, protocol: "udp", reply: "backend"}
		if err := probe.run(r, 15*time.Second); err != nil {
			return err
		}
		if err := conn25WaitState(r, 1, 5*time.Second, func(body string) bool {
			return strings.Contains(body, fmt.Sprintf(`"transitIP":%q`, pair[1]))
		}); err != nil {
			return err
		}
		r.record("conn25 TSMP recovery", pair[1])
	}
	return nil
}

func conn25UnknownMagic(r scenarioRun) error {
	for _, test := range []struct {
		family, address, unreachable string
	}{
		{"-4", "198.19.0.5", "Destination Host Unreachable"},
		{"-6", "fd00:1::ffff", "Address unreachable"},
	} {
		out, err := sys.InNetns(r.ctx, r.nodes[0].netns(), "ping", test.family, "-n", "-c", "1",
			"-W", "2", test.address).CombinedOutput()
		if err == nil || !strings.Contains(string(out), test.unreachable) {
			return fail("conn25 unmapped magic %s: %v: %s", test.address, err, out)
		}
		r.record("conn25 unmapped magic", test.address)
	}
	return nil
}

func conn25WaitState(r scenarioRun, index int, timeout time.Duration, want func(string) bool) error {
	ctx, cancel := context.WithTimeout(r.ctx, timeout)
	defer cancel()
	var body string
	err := sys.WaitForDelay(ctx, func() (bool, error) {
		var err error
		body, err = r.nodes[index].localAPI(ctx, "/localapi/v0"+conn25StatePath)
		return err == nil && want(body), nil
	}, 250*time.Millisecond)
	if err != nil {
		return fail("conn25 state node%d: %s (%v)", index, body, err)
	}
	return nil
}

func conn25WithdrawRoutes(r scenarioRun, client key.NodePublic) error {
	ctx, cancel := context.WithTimeout(r.ctx, 12*time.Second)
	defer cancel()
	type route struct{ family, prefix string }
	magic := []route{{"-4", "198.19.0.1/32"}, {"-6", "fd00:1::/64"}}
	transit := []route{{"-4", "198.18.0.1/32"}, {"-6", "fe80:25::1/128"}}
	check := func(routes []route, installed bool) error {
		for _, route := range routes {
			err := sys.WaitFor(ctx, func() (bool, error) {
				out, err := sys.InNetns(ctx, r.nodes[0].netns(), "ip", route.family, "-j", "route",
					"show", "table", "52", "exact", route.prefix).Output()
				return err == nil && (strings.TrimSpace(string(out)) != "[]") == installed, nil
			})
			if err != nil {
				return fail("conn25 OS route %s installed=%t: %v", route.prefix, installed, err)
			}
		}
		return nil
	}
	if err := check(magic, true); err != nil {
		return err
	}
	if err := check(transit, false); err != nil {
		return err
	}
	r.t.control.SetNodeCapMap(client, nil)
	if err := check(magic, false); err != nil {
		return err
	}
	r.record("conn25 OS routes", "magic ranges withdrawn")
	return nil
}
