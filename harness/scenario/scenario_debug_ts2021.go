// Compare standalone TS2021 diagnostics against the pinned client and test control.

package scenario

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"

	"subscale/harness/sys"
)

const ts2021Control = "ts2021-control.test"
const ts2021ACE = "ts2021-ace.test"
const ts2021Default = "controlplane.tailscale.com"

func init() {
	register(scenarioDef{name: "debug-ts2021", nodes: 1, run: standaloneRun(runDebugTS2021)})
}

var (
	ts2021Time     = regexp.MustCompile(`(?m)^\d\d:\d\d:\d\d\.\d{6} `)
	ts2021Key      = regexp.MustCompile(`mkey:[0-9a-f]{64}`)
	ts2021Port     = regexp.MustCompile(`(127\.0\.0\.\d+):[1-9]\d{3,4}`)
	ts2021ProxyLog = regexp.MustCompile(`(?m)^tshttpproxy: (using proxy |CONNECT response from ).*\n`)
	ts2021Winner   = regexp.MustCompile(`(?m)^\[v1\] controlhttp: succeeded dialing .+\n`)
)

type ts2021Fixture struct {
	bin, root, out string
	lines          *strings.Builder
	env            []string
}

func runDebugTS2021(ctx context.Context, impl pairing, out string, lines *strings.Builder) error {
	bin, err := sys.ImplBinary(impl.cli.String(), "tailscale")
	if err != nil {
		return err
	}
	if impl.cli == refImpl {
		bin = sys.RepoFile("build/ref-ace/tailscale")
	}
	f := ts2021Fixture{bin: bin, root: filepath.Join(out, "control-root.pem"), out: out, lines: lines}
	ca, err := harnessTLSCert("Harness CA", nil, true)
	if err != nil {
		return err
	}
	cert, err := harnessTLSCert(ts2021Control, &ca, false, ts2021Control, ts2021ACE, ts2021Default, "127.0.0.1")
	if err != nil {
		return err
	}
	if err := os.WriteFile(f.root, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: ca.Certificate[0],
	}), 0600); err != nil {
		return err
	}
	hosts, err := os.OpenFile("/etc/hosts", os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(hosts, "127.0.0.1", ts2021Control, ts2021ACE, ts2021Default)
	hosts.Close()
	if err != nil {
		return err
	}
	control := &testcontrol.Server{Logf: logger.Discard}
	s, err := startDebugTS2021Server("127.0.0.1:443", &cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			ts2021Tunnel(w, r)
			return
		}
		control.ServeHTTP(w, r)
	}))
	if err != nil {
		return err
	}
	defer s.Close()
	if err := f.observe(ctx, "https-fallback", 0, "whoami request returned status 400 Bad Request",
		"--host=127.0.0.1", "--verbose"); err != nil {
		return err
	}
	for _, addr := range []string{"127.0.0.1:80", "127.0.0.2:80"} {
		s, err := startDebugTS2021Server(addr, nil, control)
		if err != nil {
			return err
		}
		defer s.Close()
	}
	tlsCandidate, err := startDebugTS2021Server("127.0.0.2:443", &cert, control)
	if err != nil {
		return err
	}
	defer tlsCandidate.Close()
	if err := f.observe(ctx, "default-host", 0, "whoami request returned status 400 Bad Request"); err != nil {
		return err
	}
	if err := f.cases(ctx); err != nil {
		return err
	}
	return f.proxyCases(ctx)
}

func startDebugTS2021Server(addr string, cert *tls.Certificate, handler http.Handler) (*httptest.Server, error) {
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, err
	}
	s := httptest.NewUnstartedServer(handler)
	s.Listener.Close()
	s.Listener = ln
	if cert == nil {
		s.Start()
	} else {
		s.EnableHTTP2 = true
		s.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
		s.StartTLS()
	}
	return s, nil
}

func ts2021Tunnel(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.RequestURI)
	if err != nil || host != ts2021Control || (port != "80" && port != "443") {
		http.Error(w, "bad CONNECT destination", http.StatusBadRequest)
		return
	}
	upstream, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	client, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := buffered.Flush(); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(upstream, buffered)
		upstream.(*net.TCPConn).CloseWrite()
	}()
	io.Copy(client, upstream)
	client.Close()
	<-done
}

func (f ts2021Fixture) cases(ctx context.Context) error {
	const whoami = "whoami request returned status 400 Bad Request"
	const refused = "connection refused"
	host := "--host=" + ts2021Control
	plan := filepath.Join(f.out, "plan.json")
	if err := os.WriteFile(plan, []byte(`{"Candidates":[{"IP":"127.0.0.2","DialTimeoutSec":2}]}`), 0600); err != nil {
		return err
	}
	for mask := range 16 {
		flags := []string{host}
		for bit, flag := range []string{"--ace=" + ts2021ACE, "--dial-plan=" + plan, "--connect-ip=127.0.0.1", "--verbose"} {
			if mask&(1<<bit) != 0 {
				flags = append(flags, flag)
			}
		}
		if err := f.observe(ctx, fmt.Sprintf("flags-%04b", mask), 0, whoami, flags...); err != nil {
			return err
		}
	}
	for _, c := range []struct {
		name, contains string
		exit           int
		flags          []string
	}{
		{"force-80", whoami, 0, []string{host, "--force-port=80", "--connect-ip=127.0.0.2"}},
		{"force-443", whoami, 0, []string{host, "--force-port=443", "--version=147"}},
		{"failed-noise", "error on attempt 2/2:", 0, []string{host, "--connect-ip=127.0.0.4"}},
		{"failed-key", refused, 1, []string{"--host=127.0.0.4"}},
	} {
		if err := f.observe(ctx, c.name, c.exit, c.contains, c.flags...); err != nil {
			return err
		}
	}
	if err := os.WriteFile(plan, []byte(`{"Candidates":[{"ACEHost":"ts2021-ace.test","IP":"127.0.0.1","DialTimeoutSec":2}]}`), 0600); err != nil {
		return err
	}
	if err := f.observe(ctx, "ace-plan", 0, whoami, host, "--dial-plan="+plan); err != nil {
		return err
	}
	if err := os.WriteFile(plan, []byte(`{"Candidates":[{"IP":"127.0.0.4","DialTimeoutSec":2}]}`), 0600); err != nil {
		return err
	}
	if err := f.observe(ctx, "dns-fallback", 0, "falling back to DNS", host, "--dial-plan="+plan); err != nil {
		return err
	}
	return f.race(ctx, plan, host)
}

func (f ts2021Fixture) race(ctx context.Context, plan, host string) error {
	stall, err := startDebugTS2021Server("127.0.0.3:80", nil, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	if err != nil {
		return err
	}
	defer stall.Close()
	if err := os.WriteFile(plan, []byte(`{"Candidates":[
		{"IP":"127.0.0.3","DialTimeoutSec":2,"Priority":100},
		{"IP":"127.0.0.2","DialStartDelaySec":0.1,"DialTimeoutSec":2}
	]}`), 0600); err != nil {
		return err
	}
	return f.observe(ctx, "race", 0, "@ 127.0.0.2 from dial plan", host, "--dial-plan="+plan, "--verbose")
}

func (f ts2021Fixture) proxyCases(ctx context.Context) error {
	var connects atomic.Int32
	proxy, err := startDebugTS2021Server("127.0.0.5:443", nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.RequestURI != ts2021Control+":443" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		connects.Add(1)
		ts2021Tunnel(w, r)
	}))
	if err != nil {
		return err
	}
	defer proxy.Close()
	const whoami = "whoami request returned status 400 Bad Request"
	f.env = []string{"HTTPS_PROXY=" + proxy.URL, "NO_PROXY=", "no_proxy="}
	flags := []string{"--host=" + ts2021Control, "--force-port=443", "--verbose"}
	if err := f.observe(ctx, "proxy-connect", 0, whoami, flags...); err != nil {
		return err
	}
	if got := connects.Load(); got != 2 {
		return fail("debug ts2021: got %d CONNECT requests, want one each for /key and Noise", got)
	}
	f.env = append(f.env, "NO_PROXY="+ts2021Control)
	if err := f.observe(ctx, "proxy-bypass", 0, whoami, flags...); err != nil {
		return err
	}
	if got := connects.Load(); got != 2 {
		return fail("debug ts2021: NO_PROXY issued %d CONNECT requests", got-2)
	}
	return nil
}

func (f ts2021Fixture) observe(ctx context.Context, name string, want int, contains string, flags ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	args := append([]string{"debug", "ts2021"}, flags...)
	cmd := exec.CommandContext(ctx, f.bin, args...)
	cmd.Args[0] = "tailscale"
	cmd.Env = append(cmd.Environ(), "SSL_CERT_FILE="+f.root, "HTTP_PROXY=", "HTTPS_PROXY=",
		"http_proxy=", "https_proxy=", "ALL_PROXY=", "TS_FORCE_NOISE_443=", "TS_USE_CONTROL_DIAL_PLAN=true")
	cmd.Env = append(cmd.Env, f.env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code, err := processExitCode(cmd.Run())
	if err != nil {
		return err
	}
	normalize := func(text string) string {
		text = ts2021Time.ReplaceAllString(text, "")
		// Subscale omits these Go diagnostics because they can print proxy credentials.
		text = ts2021ProxyLog.ReplaceAllString(text, "")
		text = ts2021Key.ReplaceAllString(text, "<key>")
		text = ts2021Port.ReplaceAllString(text, "${1}:<port>")
		// In Go the candidate goroutine can print success after the HTTP/2 trace.
		winners := ts2021Winner.FindAllString(text, -1)
		return ts2021Winner.ReplaceAllString(text, "") + strings.Join(winners, "")
	}
	fmt.Fprintf(f.lines, "%s: %s\n", name, jsonText(cliResult{Exit: code,
		Stdout: normalize(stdout.String()), Stderr: normalize(stderr.String())}))
	if code != want || !strings.Contains(stdout.String(), contains) {
		return fail("debug ts2021 %s: exit %d, stdout %q, stderr %q", name, code, &stdout, &stderr)
	}
	return nil
}
