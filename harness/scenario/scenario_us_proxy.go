// Compare outbound SOCKS5 and HTTP proxy dials over userspace networking.

package scenario

import (
	"context"
	_ "embed"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"subscale/harness/command"
	"subscale/harness/sys"
)

type proxyChecks struct {
	name, httpAddr  string
	modes           []string
	checkHTTPErrors bool
}

func init() {
	for _, proxy := range []proxyChecks{
		{name: "us-socks5", httpAddr: "127.0.0.1:11080", modes: []string{"socks", "mux"}},
		{name: "us-httpproxy", httpAddr: "127.0.0.1:18080", modes: []string{"http", "connect"}, checkHTTPErrors: true},
	} {
		register(scenarioDef{name: proxy.name, nodes: 2, userspace: []int{0, 1},
			daemonArgs:  map[int][]string{1: {"--socks5-server=127.0.0.1:11080", "--outbound-http-proxy-listen=" + proxy.httpAddr}},
			setup:       func(r *scenarioRun) error { return proxyDNSConfig(r.t) },
			prepareNode: prepareProxyNode, run: bodyRun(proxy.run)})
	}
	command.RegisterInternal("us-proxy-server", proxyServer)
}

func proxyServer(ctx context.Context, args []string) error {
	ln, err := net.Listen("tcp", args[1])
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Println(ln.Addr())
	return http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "proxy-ok\n")
	}))
}

func proxyListen(ctx context.Context, ns, host string) (string, func(), error) {
	self, err := sys.HarnessBinary()
	if err != nil {
		return "", nil, err
	}
	cmd := sys.InNetns(ctx, ns, self, "us-proxy-server", net.JoinHostPort(host, "0"))
	address, _, closeServer, err := startReady(cmd)
	if err != nil {
		return "", nil, err
	}
	return strings.TrimSpace(address), closeServer, nil
}

func proxyCurl(ctx context.Context, n *node, mode, address string) error {
	proxy := map[string]string{"socks": "socks5h://127.0.0.1:11080", "mux": "http://127.0.0.1:11080"}[mode]
	if proxy == "" {
		proxy = "http://127.0.0.1:18080"
	}
	args := []string{"--silent", "--show-error", "--fail", "--max-time", "8", "--noproxy", "", "--proxy", proxy}
	if mode == "connect" {
		args = append(args, "--proxytunnel")
	}
	args = append([]string{"curl"}, append(args, "http://"+address+"/probe?q=1")...)
	out, err := sys.InNetns(ctx, n.netns(), args...).CombinedOutput()
	if err != nil || string(out) != "proxy-ok\n" {
		return fail("proxy %s %s: %v: %s", mode, address, err, out)
	}
	return nil
}

func (proxy proxyChecks) run(r scenarioRun) error {
	ctx, a, b := r.ctx, r.nodes[1], r.nodes[0]
	modes := proxy.modes
	if proxy.checkHTTPErrors {
		if err := proxyHTTPErrors(r, a); err != nil {
			return err
		}
	}
	st, err := b.status(ctx)
	if err != nil {
		return err
	}
	address, closeServer, err := proxyListen(ctx, b.netns(), "0.0.0.0")
	if err != nil {
		return err
	}
	defer closeServer()
	_, port, _ := net.SplitHostPort(address)
	for _, mode := range modes {
		for _, host := range append(st.Self.TailscaleIPs, "node0", "node0.tail.test") {
			if err := proxyCurl(ctx, a, mode, net.JoinHostPort(host, port)); err != nil {
				return err
			}
			r.record(mode+".tailnet."+host, "proxy-ok")
		}
	}
	internet, err := net.Listen("tcp4", bridgeIP+":0")
	if err != nil {
		return err
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { _, _ = io.WriteString(w, "proxy-ok\n") })}
	defer server.Close()
	go server.Serve(internet)
	for _, mode := range modes {
		_, internetPort, _ := net.SplitHostPort(internet.Addr().String())
		for _, host := range []string{bridgeIP, "external.test"} {
			if err := proxyCurl(ctx, a, mode, net.JoinHostPort(host, internetPort)); err != nil {
				return err
			}
			r.record(mode+".internet."+host, "proxy-ok")
		}
	}
	if err := proxyUDP(r, a, b, ""); err != nil {
		return err
	}
	if err := proxyQuad100(r, a, "direct"); err != nil {
		return err
	}
	if err := proxyExit(r, a, b, modes); err != nil {
		return err
	}
	return proxyQuad100(r, a, "exit")
}

func proxyExit(r scenarioRun, a, b *node, modes []string) error {
	ns, err := tcpForwardHosts(r.ctx, r.t, b)
	if err != nil {
		return err
	}
	if _, err := b.patchPrefs(r.ctx, `{"AdvertiseRoutesSet":true,"AdvertiseRoutes":["0.0.0.0/0","::/0"]}`); err != nil {
		return fail("proxy exit advertise: %v", err)
	}
	st, err := b.status(r.ctx)
	if err != nil {
		return err
	}
	k, err := st.nodeKey()
	if err != nil {
		return err
	}
	r.t.control.SetSubnetRoutes(k, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")})
	wait, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	if err := sys.WaitFor(wait, func() (bool, error) {
		s, err := a.status(wait)
		if err != nil {
			return false, err
		}
		for _, p := range s.Peer {
			if p.ExitNodeOption {
				return true, nil
			}
		}
		return false, nil
	}); err != nil {
		return err
	}
	if _, err := a.patchPrefs(r.ctx, fmt.Sprintf(`{"ExitNodeIDSet":true,"ExitNodeID":%q}`, st.Self.ID)); err != nil {
		return fail("proxy exit select: %v", err)
	}
	address, closeServer, err := proxyListen(r.ctx, ns, internetIP)
	if err != nil {
		return err
	}
	defer closeServer()
	for _, mode := range modes {
		if err := proxyCurl(r.ctx, a, mode, address); err != nil {
			return err
		}
		r.record(mode+".exit", "proxy-ok")
		_, port, _ := net.SplitHostPort(address)
		if err := proxyCurl(r.ctx, a, mode, net.JoinHostPort(mode+".exit.external.test", port)); err != nil {
			return err
		}
		r.record(mode+".exit.dns", "proxy-ok")
	}
	return proxyUDP(r, a, b, ns)
}

// proxyHTTPErrors records the status, the header names in order and the values of
// headers that carry neither Go's error text nor the time, for failed dials, an
// origin-form request and an origin that hangs up without replying, each asked with
// and without Connection: close.
func proxyHTTPErrors(r scenarioRun, a *node) error {
	out, err := sys.InNetns(r.ctx, a.netns(), "python3", "-c", proxyHTTPErrorProbe).CombinedOutput()
	if err != nil {
		return fail("HTTP proxy errors: %v: %s", err, out)
	}
	r.record("http.errors", strings.Split(strings.TrimSpace(string(out)), "\n"))
	return nil
}

//go:embed scripts/proxy_http_error_probe.py
var proxyHTTPErrorProbe string
