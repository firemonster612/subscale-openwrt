// Measure one-way TCP throughput and daemon CPU time over kernel TUN.

package scenario

import (
	"context"
	_ "embed"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"subscale/harness/sys"
)

const (
	tunBulkScenario       = "tun-bulk"
	tunBulkSubnetScenario = "tun-bulk-subnet"
	tunBulkSubnetHost     = "10.123.0.1"
)

var tunBulkSubnet = netip.PrefixFrom(netip.MustParseAddr(tunBulkSubnetHost), 24).Masked()

func init() {
	register(scenarioDef{
		name:      tunBulkScenario,
		nodes:     2,
		byName:    true,
		sampleRef: true,
		setup:     tunBulkPeers,
		run:       bodyRun(tunBulkTransfers(tunBulkDirectTransfers).run),
	},
		scenarioDef{name: tunBulkSubnetScenario, nodes: 2, byName: true, sampleRef: true, setup: tunBulkPeers,
			upArgs: tunBulkSubnetUpArgs, run: bodyRun(tunBulkTransfers(tunBulkSubnetTransfers).run)})
}

// tunBulkSubnetUpArgs routes node1's subnet through it for node0.
func tunBulkSubnetUpArgs(_ *scenarioRun, n *node) ([]string, error) {
	if n.index == 0 {
		return []string{"--accept-routes"}, nil
	}
	if err := sys.EnableUDPGROForwarding(n.netns(), "eth0"); err != nil {
		return nil, err
	}
	return []string{"--advertise-routes=" + tunBulkSubnet.String()}, nil
}

// tunBulkPeers registers the synthetic peers TUN_BULK_EXTRA_PEERS asks a bulk benchmark for.
func tunBulkPeers(r *scenarioRun) error {
	raw := os.Getenv("TUN_BULK_EXTRA_PEERS")
	if raw == "" {
		return nil
	}
	count, err := strconv.Atoi(raw)
	if err != nil || count < 0 || count > 2000 {
		return fmt.Errorf("TUN_BULK_EXTRA_PEERS must be an integer in [0, 2000], got %q", raw)
	}
	r.addPeers(count)
	return nil
}

// activateTunBulkPeers sends one UDP datagram from node0 to each of the first
// TUN_BULK_ACTIVE_PEERS synthetic peers. Their handshakes never complete, but the daemon
// holds a WireGuard session and a magicsock path for each through the transfers, so the
// memory report covers that many active peers.
func activateTunBulkPeers(r scenarioRun, extra int) error {
	raw := os.Getenv("TUN_BULK_ACTIVE_PEERS")
	if raw == "" {
		return nil
	}
	count, err := strconv.Atoi(raw)
	if err != nil || count < 0 || count > extra {
		return fmt.Errorf("TUN_BULK_ACTIVE_PEERS must be an integer in [0, TUN_BULK_EXTRA_PEERS=%d], got %q", extra, raw)
	}
	if out, err := sys.InNetns(r.ctx, r.nodes[0].netns(), "python3", "-I", "-c", tunBulkActivatePeers, raw).CombinedOutput(); err != nil {
		return fail("node0 activating %d peers: %v: %s", count, err, out)
	}
	fmt.Printf("tun-bulk node0 active peers=%d\n", count)
	return nil
}

func waitTunBulkPeers(ctx context.Context, n *node, want int) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var got int
	err := sys.WaitFor(ctx, func() (bool, error) {
		stdout, stderr, code, err := n.cli(ctx, "status", "--json")
		if err != nil || code != 0 {
			return false, fail("exit %d: %v: %s", code, err, stderr)
		}
		s, err := decodeStatus(stdout)
		if err != nil {
			return false, err
		}
		got = len(s.Peer)
		return got == want, nil
	})
	if err != nil {
		return fail("node%d status showed %d peers, want %d: %v", n.index, got, want, err)
	}
	fmt.Printf("tun-bulk node%d status peers=%d\n", n.index, got)
	return nil
}

type tunBulkTransfers func(scenarioRun, []string, int) error

func (r scenarioRun) waitBulkPeers() error {
	for _, n := range r.nodes {
		if err := waitTunBulkPeers(r.ctx, n, r.t.control.NumNodes()-1); err != nil {
			return err
		}
	}
	return nil
}

func (transfer tunBulkTransfers) run(r scenarioRun) error {
	if err := r.waitBulkPeers(); err != nil {
		return err
	}
	if err := activateTunBulkPeers(r, r.t.control.NumNodes()-len(r.nodes)); err != nil {
		return err
	}
	load, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return err
	}
	fmt.Println("tun-bulk load1=" + strings.Fields(string(load))[0])
	hz, err := clockTicks(r.ctx)
	if err != nil {
		return err
	}

	addresses, err := r.ipv4s()
	if err != nil {
		return err
	}
	for i, src := range r.nodes {
		dst := r.nodes[1-i]
		if err := tunBulkDirect(r.ctx, src, addresses[dst.index]); err != nil {
			return err
		}
	}
	r.record("direct", true)
	return transfer(r, addresses, hz)
}

func tunBulkSubnetTransfers(r scenarioRun, _ []string, hz int) error {
	if err := prepareTunBulkSubnet(r); err != nil {
		return err
	}
	for _, flows := range []int{1, 4} {
		if err := tunBulkTransfer(r.ctx, r.nodes[0], r.nodes[1], tunBulkSubnetHost, flows, hz); err != nil {
			return err
		}
		r.record(fmt.Sprintf("subnet.%d-flows", flows), "received 256 MiB")
	}
	return nil
}

func tunBulkDirectTransfers(r scenarioRun, addresses []string, hz int) error {
	for _, flows := range []int{1, 4} {
		for i, src := range r.nodes {
			dst := r.nodes[1-i]
			if err := tunBulkTransfer(r.ctx, src, dst, addresses[dst.index], flows, hz); err != nil {
				return err
			}
			r.record(fmt.Sprintf("node%d-to-node%d.%d-flows", src.index, dst.index, flows), "received 256 MiB")
		}
	}
	return nil
}

func prepareTunBulkSubnet(r scenarioRun) error {
	src, dst := r.nodes[0], r.nodes[1]
	if err := sys.IP(r.ctx, "-n", dst.netns(), "addr", "add", tunBulkSubnetHost+"/32", "dev", "lo"); err != nil {
		return err
	}
	publicKey, err := dst.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	if err := sys.WaitFor(ctx, func() (bool, error) {
		n := r.t.control.Node(publicKey)
		if n == nil {
			return false, nil
		}
		routes := n.Hostinfo.RoutableIPs()
		return routes.Len() == 1 && routes.At(0) == tunBulkSubnet, nil
	}); err != nil {
		return fail("node%d never advertised %s: %v", dst.index, tunBulkSubnet, err)
	}
	r.t.control.SetSubnetRoutes(publicKey, []netip.Prefix{tunBulkSubnet})
	if err := sys.WaitFor(ctx, func() (bool, error) {
		routes, err := table52(ctx, src)
		return strings.Contains(routes, tunBulkSubnet.String()+" dev ts0"), err
	}); err != nil {
		return fail("node%d missing subnet route through TUN: %v", src.index, err)
	}
	return nil
}

func tunBulkDirect(ctx context.Context, src *node, dst string) error {
	out, stderr, code, err := src.cli(ctx, "ping", "-c", "10", "--until-direct=true", dst)
	if code == 0 && err == nil {
		for _, line := range strings.Split(out, "\n") {
			_, route, ok := strings.Cut(line, " via ")
			if !ok {
				continue
			}
			fields := strings.Fields(route)
			if len(fields) > 0 {
				if _, err := netip.ParseAddrPort(fields[0]); err == nil {
					fmt.Printf("tun-bulk node%d direct %s\n", src.index, fields[0])
					return nil
				}
			}
		}
	}
	return fail("node%d tailscale ping %s: no direct reply, exit %d: %v: %s%s", src.index, dst, code, err, out, stderr)
}

const tunBulkBytes = 256 << 20

func tunBulkTransfer(ctx context.Context, src, dst *node, address string, flows, hz int) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	sink, stop, err := startTunBulkSink(ctx, dst, address)
	if err != nil {
		return err
	}
	defer stop()

	before, err := tunBulkCounters(src, dst)
	if err != nil {
		return err
	}
	start := time.Now()
	if err := sendTunBulk(ctx, src, sink, flows, tunBulkBytes); err != nil {
		return fail("node%d to node%d TCP: %v", src.index, dst.index, err)
	}
	elapsed := time.Since(start).Seconds()
	after, err := tunBulkCounters(src, dst)
	if err != nil {
		return err
	}

	fmt.Printf("TUN_BULK src=%d dst=%d flows=%d bytes=%d seconds=%.6f MBps=%.3f hz=%d",
		src.index, dst.index, flows, tunBulkBytes, elapsed, tunBulkBytes/elapsed/1e6, hz)
	for i, role := range []string{"sender", "receiver"} {
		fmt.Printf(" %s_user=%d %s_sys=%d %s_tun_rx_pkts=%d %s_tun_tx_pkts=%d %s_tun_rx_bytes=%d %s_tun_tx_bytes=%d",
			role, after[i].user-before[i].user, role, after[i].system-before[i].system,
			role, after[i].rxPackets-before[i].rxPackets, role, after[i].txPackets-before[i].txPackets,
			role, after[i].rxBytes-before[i].rxBytes, role, after[i].txBytes-before[i].txBytes)
	}
	fmt.Println()
	return nil
}

type tunBulkSample struct {
	daemonCPU
	rxPackets, txPackets, rxBytes, txBytes uint64
}

func tunBulkCounters(nodes ...*node) ([]tunBulkSample, error) {
	samples := make([]tunBulkSample, 0, len(nodes))
	for _, n := range nodes {
		cpu, err := n.cpuTicks()
		if err != nil {
			return nil, err
		}
		base := n.procDir()
		dev, err := os.ReadFile(base + "/net/dev")
		if err != nil {
			return nil, err
		}
		var tun []string
		for _, line := range strings.Split(string(dev), "\n") {
			name, counters, _ := strings.Cut(line, ":")
			if strings.TrimSpace(name) == "ts0" {
				tun = strings.Fields(counters)
				break
			}
		}
		if len(tun) < 10 {
			return nil, fmt.Errorf("missing ts0 counters in %s/net/dev", base)
		}
		sample := tunBulkSample{daemonCPU: cpu}
		values := []*uint64{&sample.rxPackets, &sample.txPackets, &sample.rxBytes, &sample.txBytes}
		for i, field := range []string{tun[1], tun[9], tun[0], tun[8]} {
			*values[i], err = strconv.ParseUint(field, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("node%d counter %q: %w", n.index, field, err)
			}
		}
		samples = append(samples, sample)
	}
	return samples, nil
}

//go:embed scripts/tun_bulk_activate_peers.py
var tunBulkActivatePeers string
