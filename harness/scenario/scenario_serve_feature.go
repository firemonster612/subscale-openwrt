// Compare Serve and Funnel enablement through authenticated control and the CLI.

package scenario

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"tailscale.com/tailcfg"
)

func init() {
	register(scenarioDef{name: "serve-feature", nodes: 1, setup: serveFeatureSetup, run: idleRun(serveFeature)})
}

func serveFeatureSetup(r *scenarioRun) error {
	r.t.control.DefaultNodeCapabilities = &tailcfg.NodeCapMap{}
	return magicDNSSetup(r)
}

const approvalURL = "https://example.test/enable-feature"

func serveFeature(r scenarioRun) error {
	n := r.nodes[0]
	r.t.control.EnableFeatureQuery(func(feature string) (*tailcfg.QueryFeatureResponse, int) {
		switch feature {
		case "serve":
			return &tailcfg.QueryFeatureResponse{
				Text: strings.Repeat("Enable Serve for this tailnet.\n", 48),
			}, http.StatusOK
		case "funnel":
			return &tailcfg.QueryFeatureResponse{
				Text: "Enable funnel for this tailnet.",
				URL:  approvalURL, ShouldWait: true,
			}, http.StatusOK
		case "complete":
			return &tailcfg.QueryFeatureResponse{Complete: true}, http.StatusOK
		default:
			return &tailcfg.QueryFeatureResponse{Text: "Feature unavailable"}, http.StatusUnprocessableEntity
		}
	})
	for _, req := range []struct{ method, query string }{
		{"GET", "?feature=serve"}, {"POST", ""}, {"POST", "?feature=serve"},
	} {
		if err := recordAPI(r, n, req.method, "query-feature"+req.query, ""); err != nil {
			return err
		}
	}
	out, stderr, code, err := n.cli(r.ctx, n.upArgs(r.t.url, 15*time.Second)...)
	if err != nil || code != 0 {
		return fail("login: %d %s %s %v", code, out, stderr, err)
	}
	for _, feature := range []string{"serve", "funnel", "complete", "unsupported"} {
		if err := recordAPI(r, n, "POST", "query-feature?feature="+feature, ""); err != nil {
			return err
		}
	}
	s := newServeClient(r, n)
	defer s.client.transport.CloseIdleConnections()
	if err := serveCLICommand(r.ctx, s, []string{"serve", "--bg", "text:hello"}); err != nil {
		return err
	}
	if err := serveFeatureApproval(r, n); err != nil {
		return err
	}
	return serveFeatureDown(r, n)
}

func serveFeatureDown(r scenarioRun, n *node) error {
	out, stderr, code, err := n.cli(r.ctx, "down")
	if err != nil || code != 0 {
		return fail("down: %d %s %s %v", code, out, stderr, err)
	}
	const path = "/localapi/v0/query-feature?feature=complete"
	query := func() (int, string, error) {
		res, err := n.localAPIClient().stream(r.ctx, "POST", path, nil,
			http.Header{"Connection": {"close"}}, 12*time.Second)
		if err != nil {
			return 0, "", err
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		return res.StatusCode, string(body), err
	}
	code, out, err = query()
	if err != nil || code != http.StatusOK || !strings.Contains(out, `"Complete":true`) {
		return fail("query after down: %d %s %v", code, out, err)
	}
	r.record("feature.down", out)

	listener := r.t.control.HTTPTestServer.Listener
	addr := listener.Addr().String()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if err := listener.Close(); err != nil {
		return err
	}
	if _, err := inspectNetns(r.ctx, n, "ss", "-K", "dst", bridgeIP, "dport", "=", port); err != nil {
		return err
	}
	code, out, err = query()
	if err != nil || code != http.StatusInternalServerError {
		return fail("query with control offline: %d %s %v", code, out, err)
	}
	r.record("feature.offline", strings.ReplaceAll(out, addr, "CONTROL"))
	return nil
}

func serveFeatureApproval(r scenarioRun, n *node) error {
	ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	defer cancel()
	cmd := n.cliCommand(ctx, 0, "funnel", "--bg", "text:hello")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	finished := false
	defer func() {
		if !finished {
			stopProcess(cmd)
		}
	}()
	reader := bufio.NewReader(stdout)
	var output strings.Builder
	for !strings.Contains(output.String(), approvalURL) {
		line, err := reader.ReadString('\n')
		output.WriteString(line)
		if err != nil {
			return fail("no approval URL: %q (%v)", output.String(), err)
		}
	}
	// Both clients open a bus watch after printing the approval URL and
	// uploading their awaiting_enablement counter.
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	key, err := r.t.registeredNodeKey(n)
	if err != nil {
		return err
	}
	r.t.control.SetNodeCapMap(key, tailcfg.NodeCapMap{
		"https": nil, "funnel": nil, funnelPorts + "443": nil,
	})
	rest, readErr := io.ReadAll(reader)
	output.Write(rest)
	waitErr := cmd.Wait()
	finished = true
	if readErr != nil || waitErr != nil || !strings.Contains(output.String(), "Success.\n") {
		return fail("approval: %q %q, %v %v", output.String(), stderr.String(), readErr, waitErr)
	}
	r.record("funnel.approval", map[string]string{"stdout": output.String(), "stderr": stderr.String()})
	return recordAPI(r, n, "GET", "serve-config", "")
}
