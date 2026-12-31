// Exercise PeerAPI's exact IPv4/IPv6 userspace listeners and their ACL exception.

package scenario

import (
	"bufio"
	"context"
	_ "embed"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"subscale/harness/memory"
	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "us-taildrop", nodes: 2, userspace: []int{1}, matrix: matrixPairings, run: bodyRun(withAddresses(taildrop))},
		scenarioDef{name: "us-peerapi", nodes: 2, userspace: []int{1}, run: bodyRun(withAddresses(userspacePeerAPI))})
}

func userspacePeerAPI(r scenarioRun) error {
	nodes := r.nodes
	target := nodes[1]
	ports, _, err := peerAPIPorts(r.ctx, r.t, target)
	if err != nil {
		return err
	}
	own, err := target.status(r.ctx)
	if err != nil {
		return err
	}
	if err := userspaceDialPeerAPI(r); err != nil {
		return err
	}
	for _, shields := range []bool{false, true} {
		if _, err := target.patchPrefs(r.ctx,
			fmt.Sprintf(`{"ShieldsUpSet":true,"ShieldsUp":%t}`, shields)); err != nil {
			return fail("userspace shields patch: %v", err)
		}
		for _, ip := range own.Self.TailscaleIPs {
			proto := "peerapi4"
			if strings.Contains(ip, ":") {
				proto = "peerapi6"
			}
			out, err := sys.InNetns(r.ctx, nodes[0].netns(), "python3", "-c", userspacePeerAPIProbe, ip, fmt.Sprint(ports[proto])).CombinedOutput()
			if err != nil {
				return fail("userspace PeerAPI %s: %v: %s", ip, err, out)
			}
			r.record(fmt.Sprintf("%s.shields-%t", proto, shields), strings.TrimSpace(string(out)))
		}
	}
	return recordClientMetrics(r, target, "peerapi-metrics", func(name string) bool {
		return strings.HasPrefix(name, "peerapi_")
	})
}

func taildropBulkCopy(ctx context.Context, sender, receiver *node, file, address string) error {
	var monitor *memory.Monitor
	var target *node
	for _, n := range []*node{sender, receiver} {
		if n.userspace && n.impl.daemon == oursImpl {
			target = n
			monitor = memory.Watch(n.cmd.Process.Pid, filepath.Join(n.dir, "tailscaled"))
			break
		}
	}
	_, copyErr := taildropCLI(ctx, sender, "", "file", "cp", file, address+":")
	if monitor != nil {
		usage, err := monitor.Finish()
		if err != nil {
			return err
		}
		report := fmt.Sprintf("bulk Taildrop sender=node%d: %s\n", sender.index, usage)
		fmt.Printf("node%d %s", target.index, report)
		if err := os.WriteFile(filepath.Join(target.dir, fmt.Sprintf("bulk-rss-from-%d.txt", sender.index)), []byte(report), 0600); err != nil {
			return err
		}
		if err := usage.CheckAgainst(target.ceiling); err != nil {
			return err
		}
	}
	return copyErr
}

func userspaceDialPeerAPI(r scenarioRun) error {
	ports, _, err := peerAPIPorts(r.ctx, r.t, r.nodes[0])
	if err != nil {
		return err
	}
	own, err := r.nodes[0].status(r.ctx)
	if err != nil {
		return err
	}
	for _, ip := range own.Self.TailscaleIPs {
		proto := "peerapi4"
		if strings.Contains(ip, ":") {
			proto = "peerapi6"
		}
		res, c, err := rawDial(r.nodes[1].socket(), ip, fmt.Sprint(ports[proto]), "tcp")
		if err != nil {
			return err
		}
		defer c.Close()
		if res.StatusCode != http.StatusSwitchingProtocols {
			return fail("userspace dial: %d", res.StatusCode)
		}
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: peer\r\nConnection: close\r\n\r\n"); err != nil {
			return err
		}
		reply, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			return err
		}
		data, err := io.ReadAll(reply.Body)
		reply.Body.Close()
		c.Close()
		if err != nil || reply.StatusCode != 200 || !strings.Contains(string(data), "<h1>Hello,") {
			return fail("userspace dial PeerAPI: %d: %v: %s", reply.StatusCode, err, data)
		}
		r.record("dial."+proto, "200 Hello")
	}
	return nil
}

//go:embed scripts/userspace_peer_api_probe.py
var userspacePeerAPIProbe string
