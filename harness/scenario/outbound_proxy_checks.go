// Verify proxy bypass and a refused proxy after restarting the test daemons.

package scenario

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/sys"
)

func verifyProxyExclusion(r scenarioRun, sink *logSink, authority, port string) error {
	node := r.nodes[0]
	if err := proxyFirewall(r.ctx, node.index, "-D", bridgeIP, port); err != nil {
		return err
	}
	before := sink.count()
	node.env = append(node.env, "no_proxy="+authority, "TS_LOG_TARGET="+sink.url+"/excluded")
	if err := node.restart(r.ctx, node.impl); err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(r.ctx, 7*time.Second)
	defer cancel()
	for wait.Err() == nil {
		uploads := sink.since(wait, before, time.Second)
		before += len(uploads)
		for _, upload := range uploads {
			if upload.Valid && strings.HasPrefix(upload.Path, "/excluded/") {
				r.record("proxy.no-proxy", "direct upload")
				return nil
			}
		}
	}
	return fail("NO_PROXY upload did not reach its direct origin")
}

func verifyProxyFailure(r scenarioRun, addr string) error {
	node := r.nodes[1]
	ip, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if err := proxyFirewall(r.ctx, node.index, "-A", ip, port); err != nil {
		return err
	}
	node.state = filepath.Join(node.dir, "refused.state")
	node.env = append(node.env, "TS_NO_LOGS_NO_SUPPORT=true")
	if err := node.restart(r.ctx, node.impl); err != nil {
		return err
	}
	args := loginArgs([]string{"up"}, r.t.url, loginOptions{
		hostname: node.hostname(), netfilter: "off", timeout: 2 * time.Second,
	})
	_, stderr, code, err := node.cli(r.ctx, args...)
	if err != nil {
		return err
	}
	if code != 1 || !strings.Contains(stderr, "timeout waiting for Tailscale service") {
		return fail("unreachable proxy: up exit %d: %s", code, stderr)
	}
	// The reference first tries its public bootstrap DNS servers, 3 s each where they are filtered.
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	var status nodeStatus
	var health string
	want := "proxyconnect tcp: dial tcp " + addr + ": connect: connection refused"
	if err := sys.WaitFor(ctx, func() (bool, error) {
		status, err = node.status(ctx)
		if err != nil {
			return false, nil
		}
		for _, warning := range status.Health {
			if strings.Contains(warning, want) {
				health = strings.ReplaceAll(warning, addr, "<proxy>")
				return true, nil
			}
		}
		return false, nil
	}); err != nil {
		return fail("expected refused proxy in health output: %v, state %s, health %v", err,
			status.BackendState, status.Health)
	}
	r.record("proxy.refused.up", fmt.Sprintf("%d %s", code, strings.TrimSpace(stderr)))
	r.record("proxy.refused.state", status.BackendState)
	r.record("proxy.refused.health", health)
	return nil
}
