// Compare TCPForward through filtered tailnet and local kernel listeners.

package scenario

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"subscale/harness/sys"
	"time"

	"tailscale.com/tailcfg"
)

func init() {
	register(scenarioDef{name: "serve-tcp", nodes: 2, run: bodyRun(serveTCP)},
		scenarioDef{name: "us-serve-tcp", nodes: 2, userspace: []int{1}, run: bodyRun(serveTCP)})
}

//go:embed scripts/serve_echo_server.py
var serveEchoServer string

//go:embed scripts/serve_tcp_probe.py
var serveTCPProbe string

func serveTCP(r scenarioRun) error {
	nodes := r.nodes
	ctx, cancel := context.WithTimeout(r.ctx, 60*time.Second)
	defer cancel()
	a, b := nodes[0], nodes[1]
	unix := filepath.Join(b.dir, "serve-echo.sock")
	server := sys.InNetns(ctx, b.netns(), "python3", "-u", "-c", serveEchoServer, unix, b.socket())
	line, _, stop, err := startReady(server)
	if err != nil {
		return err
	}
	defer stop()
	s := newServeClient(r, b)
	defer s.client.transport.CloseIdleConnections()
	target := "localhost:" + strings.TrimSpace(line)
	config := map[string]any{"TCP": map[string]any{
		"2222": map[string]any{"TCPForward": target},
		"2223": map[string]any{"TCPForward": target},
		"2224": map[string]any{"TCPForward": "unix:" + unix},
		"2225": map[string]any{"TCPForward": target, "ProxyProtocol": 1},
		"2226": map[string]any{"TCPForward": target, "ProxyProtocol": 2},
	}}
	data, _ := json.Marshal(config)
	code, text, _, err := s.request(ctx, "POST", string(data), "")
	if err != nil || code != 200 {
		return fail("set TCPForward: %d %s %v", code, text, err)
	}
	state, err := b.status(ctx)
	if err != nil {
		return err
	}
	daemon := b.impl.daemon.String()
	for _, ip := range state.Self.TailscaleIPs {
		nodeKey, err := state.nodeKey()
		if err != nil {
			return err
		}
		rules := []tailcfg.FilterRule{{SrcIPs: []string{"*"}, DstPorts: []tailcfg.NetPortRange{
			{IP: "*", Ports: tailcfg.PortRange{First: 0, Last: 2222}},
			{IP: "*", Ports: tailcfg.PortRange{First: 2224, Last: 65535}},
		}}}
		if !r.t.control.AddRawMapResponse(nodeKey, &tailcfg.MapResponse{PacketFilter: rules}) {
			return fail("inject serve ACL")
		}

		aclctx, aclcancel := context.WithTimeout(ctx, 5*time.Second)
		if err = sys.WaitFor(aclctx, func() (bool, error) {
			out, err := sys.InNetns(ctx, a.netns(), "python3", "-c", serveTCPUnreachable, ip).CombinedOutput()
			return strings.TrimSpace(string(out)) == "denied", err
		}); err != nil {
			aclcancel()
			policy, _ := b.localAPI(ctx, "/localapi/v0/debug-packet-filter-rules")
			return fail("serve ACL convergence: %v %s", err, policy)
		}
		aclcancel()
		out, err := sys.InNetns(ctx, a.netns(), "python3", "-u", "-c", serveTCPProbe, ip, strings.TrimSpace(line), daemon).CombinedOutput()
		if err != nil {
			return fail("serve TCP %s: %v %s", ip, err, out)
		}
		r.record("serve.tcp", strings.TrimSpace(string(out)))
		if !b.userspace {
			out, err = sys.InNetns(ctx, b.netns(), "python3", "-c", serveTCPRemoteSocket, ip).CombinedOutput()
			if err != nil {
				return fail("serve local-origin: %v %s", err, out)
			}
			r.record("serve.local", strings.TrimSpace(string(out)))
		}
	}
	if err = serveTCPReplace(ctx, a, s, state.Self.TailscaleIPs[0], target); err != nil {
		return err
	}
	return serveTCPForeground(ctx, a, s, state.Self.TailscaleIPs[0], target)
}
func serveTCPReplace(ctx context.Context, a *node, s *serveClient, ip, target string) error {
	out, err := sys.InNetns(ctx, a.netns(), "python3", "-c", serveTCPReplaceProbe, ip, s.node.socket(), target, fmt.Sprint(s.node.userspace)).CombinedOutput()
	if err != nil {
		return fail("replace serve config: %v %s", err, out)
	}
	s.record("serve.replace", strings.TrimSpace(string(out)))
	return nil
}

//go:embed scripts/serve_tcp_replace_probe.py
var serveTCPReplaceProbe string

func serveTCPForeground(ctx context.Context, a *node, s *serveClient, ip, target string) error {
	watcher, id, err := serveWatch(ctx, s)
	if err != nil {
		return err
	}
	defer watcher.Body.Close()
	forward := map[string]any{"TCP": map[string]any{"2228": map[string]any{"TCPForward": target}}}
	data, _ := json.Marshal(map[string]any{"Foreground": map[string]any{id: forward}})
	code, text, _, err := s.request(ctx, "POST", string(data), "")
	if err != nil || code != 200 {
		return fail("foreground TCP set: %d %s %v", code, text, err)
	}
	out, err := sys.InNetns(ctx, a.netns(), "python3", "-c", serveTCPOldListener, ip).CombinedOutput()
	if err != nil {
		return fail("foreground TCP: %v %s", err, out)
	}
	watcher.Body.Close()
	if err = sys.WaitFor(ctx, func() (bool, error) {
		code, text, _, err := s.request(ctx, "GET", "", "")
		return code == 200 && text == "{}", err
	}); err != nil {
		return err
	}
	s.record("serve.foreground", "TCP listener follows watch lifetime")
	return nil
}

//go:embed scripts/serve_tcp_unreachable.py
var serveTCPUnreachable string

//go:embed scripts/serve_tcp_remote_socket.py
var serveTCPRemoteSocket string

//go:embed scripts/serve_tcp_old_listener.py
var serveTCPOldListener string
