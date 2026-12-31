// Measure userspace bulk TCP through a subnet route and SOCKS5.

package scenario

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"subscale/harness/sys"
)

const bulkFlows, bulkBytes = 8, 10 << 20

func init() {
	register(scenarioDef{name: "us-bulk", nodes: 2, userspace: []int{1},
		daemonArgs: map[int][]string{1: {"--socks5-server=127.0.0.1:11080"}}, run: bodyRun(userspaceBulk)})
}

// userspaceBulk runs 8 parallel 10 MiB echoes inbound through node1's subnet
// route and outbound through its SOCKS5 proxy. Throughput and UDP receive-buffer
// drops go to bulk.txt; only pass/fail reaches the transcript.
func userspaceBulk(r scenarioRun) error {
	ctx, a, b := r.ctx, r.nodes[0], r.nodes[1]
	hostNS, err := bulkSubnet(r, a, b)
	if err != nil {
		return err
	}
	sa, err := a.status(ctx)
	if err != nil {
		return err
	}
	var report strings.Builder
	phases := []struct {
		name, ns, host string
		client         *node
		proxy          string // the SOCKS5 proxy the client dials through, if any
	}{
		{"subnet", hostNS, "10.123.0.2", a, ""},
		{"socks5", a.netns(), sa.Self.TailscaleIPs[0], b, "127.0.0.1:11080"},
	}
	for _, p := range phases {
		address, cleanup, err := tcpForwardListen(ctx, p.ns, p.host, "-", "echo")
		if err != nil {
			return err
		}
		client, proxy := p.client, p.proxy
		before := udpReceiveErrors(ctx, a, b)
		start := time.Now()
		err = tcpForwardProbe(ctx, client, tcpProbe{target: address, identity: "-", mode: strconv.Itoa(bulkBytes), count: bulkFlows, proxy: proxy})
		elapsed := time.Since(start).Seconds()
		cleanup()
		if err != nil {
			return err
		}
		after := udpReceiveErrors(ctx, a, b)
		fmt.Fprintf(&report, "%s: %d x %d MiB echo in %.2f s, %.2f MB/s each way; RcvbufErrors node0 +%d node1 +%d\n",
			p.name, bulkFlows, bulkBytes>>20, elapsed, float64(bulkFlows*bulkBytes)/elapsed/1e6,
			after[0]-before[0], after[1]-before[1])
		r.record(p.name+".bulk", fmt.Sprintf("%d x %d MiB echo and half-close passed", bulkFlows, bulkBytes>>20))
	}
	fmt.Print(report.String())
	return os.WriteFile(filepath.Join(filepath.Dir(b.dir), "bulk.txt"), []byte(report.String()), 0o644)
}

// bulkSubnet advertises node1's LAN and routes node0 through it.
func bulkSubnet(run scenarioRun, a, b *node) (string, error) {
	hostNS, err := tcpForwardHosts(run.ctx, run.t, b)
	if err != nil {
		return "", err
	}
	if _, err := b.patchPrefs(run.ctx, `{"AdvertiseRoutesSet":true,"AdvertiseRoutes":["10.123.0.0/24"]}`); err != nil {
		return "", fmt.Errorf("advertise routes: %w", err)
	}
	k, err := b.nodeKey(run.ctx)
	if err != nil {
		return "", err
	}
	run.t.control.SetSubnetRoutes(k, []netip.Prefix{netip.MustParsePrefix("10.123.0.0/24")})
	if _, err := a.patchPrefs(run.ctx, `{"RouteAllSet":true,"RouteAll":true}`); err != nil {
		return "", fmt.Errorf("accept routes: %w", err)
	}
	return hostNS, waitRoutes(run, a, "subnet", func(r string) bool { return strings.Contains(r, "10.123.0.0/24") })
}

// udpReceiveErrors reads each node namespace's UDP RcvbufErrors counter.
func udpReceiveErrors(ctx context.Context, nodes ...*node) []int {
	counts := make([]int, len(nodes))
	for i, n := range nodes {
		out, _ := sys.InNetns(ctx, n.netns(), "cat", "/proc/net/snmp").Output()
		var header []string
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 || fields[0] != "Udp:" {
				continue
			}
			if header == nil {
				header = fields
				continue
			}
			for j, name := range header {
				if name == "RcvbufErrors" && j < len(fields) {
					counts[i], _ = strconv.Atoi(fields[j])
				}
			}
		}
	}
	return counts
}

// socks5Dial opens a CONNECT tunnel to target through a no-auth SOCKS5 proxy.
func socks5Dial(ctx context.Context, proxy, target string) (net.Conn, error) {
	c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", proxy)
	if err != nil {
		return nil, err
	}
	addr, err := netip.ParseAddrPort(target)
	if err != nil {
		c.Close()
		return nil, err
	}
	request := []byte{5, 1, 0, 5, 1, 0, 1}
	request = append(request, addr.Addr().AsSlice()...)
	request = binary.BigEndian.AppendUint16(request, addr.Port())
	reply := make([]byte, 12)
	if _, err = c.Write(request); err == nil {
		_, err = io.ReadFull(c, reply)
	}
	if err == nil && (reply[0] != 5 || reply[1] != 0 || reply[3] != 0) {
		err = fmt.Errorf("SOCKS5 reply %v", reply)
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}
