// Exercise authenticated forwarding and CONNECT from isolated daemon namespaces.

package scenario

import (
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"subscale/harness/sys"
)

const testProxyIP = "10.99.0.2"
const testProxyAuth = "Basic dXNlcjpwYXNz"

func init() {
	register(scenarioDef{name: "outbound-proxy", nodes: 2, blocked: [][2]int{{0, 1}},
		prepareNode: configureProxyHosts, run: preparedRun(prepareOutboundProxy)})
}

type testOutboundProxy struct {
	control, derp, logtail string
	controlOrigin          string
	mu                     sync.Mutex
	seen                   map[string]bool
}

func (p *testOutboundProxy) observed(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.seen[key]
}

func (p *testOutboundProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Proxy-Authorization") != testProxyAuth {
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	destination := r.Host
	var key string
	switch {
	case r.Method == "CONNECT" && destination == p.control:
		key, destination = "control", p.controlOrigin
	case r.Method == "CONNECT" && destination == p.derp:
		key = "derp"
	case r.Method == "POST" && destination == p.logtail && r.URL.IsAbs() &&
		!strings.HasPrefix(r.URL.Path, "/excluded/"):
		key = "logtail"
	default:
		w.WriteHeader(http.StatusForbidden)
		return
	}
	p.mu.Lock()
	p.seen[key] = true
	p.mu.Unlock()
	if r.Method == "CONNECT" {
		tunnelProxy(w, destination)
		return
	}
	r.Header.Del("Proxy-Authorization")
	httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: destination}).ServeHTTP(w, r)
}

func tunnelProxy(w http.ResponseWriter, target string) {
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(context.Background(), "tcp", target)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	up := conn.(*net.TCPConn)
	defer up.Close()
	down, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer down.Close()
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := rw.Flush(); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(up, rw)
		_ = up.CloseWrite()
	}()
	_, _ = io.Copy(down, up)
	_ = down.Close()
	<-done
}

func proxyFirewall(ctx context.Context, i int, op, ip, port string) error {
	cmd := sys.InNetns(ctx, netnsName(i), "iptables", op, "OUTPUT", "-p", "tcp", "-d", ip,
		"--dport", port, "-j", "REJECT", "--reject-with", "tcp-reset")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("proxy firewall: %w: %s", err, out)
	}
	return nil
}

func configureProxyHosts(r *scenarioRun, n *node) error {
	hosts := filepath.Join(r.out, "proxy-hosts")
	n.launcher = []string{"unshare", "--mount", "sh", "-ec",
		`mount --bind "$1" /etc/hosts; shift; exec "$@"`, "sh", hosts}
	return nil
}

func prepareOutboundProxy(r *scenarioRun) (bodyRun, error) {
	if err := sys.IP(r.ctx, "addr", "add", testProxyIP+"/24", "dev", "tsbr0"); err != nil {
		return nil, err
	}
	control, err := sys.ListenServer(bridgeIP, r.t.control)
	if err != nil {
		return nil, err
	}
	control.StartTLS()
	r.t.cleanup = append(r.t.cleanup, func() { control.CloseClientConnections(); control.Close() })
	r.t.control.HTTPTestServer = control
	controlPort := fmt.Sprint(control.Listener.Addr().(*net.TCPAddr).Port)
	p := &testOutboundProxy{control: "example.com:" + controlPort,
		controlOrigin: control.Listener.Addr().String(), seen: make(map[string]bool)}
	r.t.url = "https://" + p.control
	roots := filepath.Join(r.out, "proxy-control-root.pem")
	if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: control.Certificate().Raw,
	}), 0600); err != nil {
		return nil, err
	}
	sink, err := startLogSink(r.t)
	if err != nil {
		return nil, err
	}
	p.logtail = strings.TrimPrefix(sink.url, "http://")
	derpPort := fmt.Sprint(r.t.control.DERPMap.Regions[1].Nodes[0].DERPPort)
	p.derp = net.JoinHostPort(bridgeIP, derpPort)
	_, logPort, _ := net.SplitHostPort(p.logtail)
	for i := range r.def.nodes {
		for _, port := range []string{controlPort, derpPort, logPort} {
			if err := proxyFirewall(r.ctx, i, "-A", bridgeIP, port); err != nil {
				return nil, err
			}
		}
	}
	proxy, err := sys.ListenServer(testProxyIP, p)
	if err != nil {
		return nil, err
	}
	proxy.Start()
	r.t.cleanup = append(r.t.cleanup, proxy.Close)
	secure, err := sys.ListenServer(testProxyIP, p)
	if err != nil {
		return nil, err
	}
	secure.StartTLS()
	r.t.cleanup = append(r.t.cleanup, secure.Close)
	hosts := filepath.Join(r.out, "proxy-hosts")
	if err := os.WriteFile(hosts, []byte("127.0.0.1 localhost\n"+testProxyIP+" proxy.example.com\n"), 0644); err != nil {
		return nil, err
	}
	securePort := fmt.Sprint(secure.Listener.Addr().(*net.TCPAddr).Port)
	addr := secure.Listener.Addr().String()
	r.nodeEnv = append(r.nodeEnv, "https_proxy=", "HTTPS_PROXY=https://user:p%61ss@proxy.example.com:"+securePort,
		"HTTP_PROXY=", "http_proxy=user:pass@"+strings.TrimPrefix(proxy.URL, "http://"), "NO_PROXY=", "no_proxy=", "TS_FORCE_NOISE_443=true",
		"SSL_CERT_FILE="+roots, "TS_NO_LOGS_NO_SUPPORT=false", "TS_LOG_TARGET="+sink.url)
	return func(r scenarioRun) error {
		if err := verifyOutboundProxy(r, p, sink); err != nil {
			return err
		}
		if err := verifyProxyExclusion(r, sink, p.logtail, logPort); err != nil {
			return err
		}
		return verifyProxyFailure(r, addr)
	}, nil
}

func verifyOutboundProxy(r scenarioRun, p *testOutboundProxy, sink *logSink) error {
	ip, err := r.nodes[1].ipv4(r.ctx)
	if err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(r.ctx, 12*time.Second)
	defer cancel()
	if err := sys.WaitFor(wait, func() (bool, error) {
		out, _, code, err := r.nodes[0].cli(wait, "ping", "-c", "1", "--until-direct=false", ip)
		return err == nil && code == 0 && strings.Contains(out, "via DERP(test)"), nil
	}); err != nil {
		return fail("ping over the proxy's DERP tunnel: %v", err)
	}
	if err := sys.WaitFor(wait, func() (bool, error) {
		return p.observed("logtail") && sink.count() > 0, nil
	}); err != nil {
		return fail("log upload through the proxy: %v", err)
	}
	for _, path := range []string{"control", "derp", "logtail"} {
		if !p.observed(path) {
			return fail("no authenticated proxy request for %s", path)
		}
		r.record("proxy."+path, "ok")
	}
	return nil
}
