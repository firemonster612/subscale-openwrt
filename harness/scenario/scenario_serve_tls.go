// Compare HTTPS and TLS-terminated TCP using the pinned fake CA.

package scenario

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/sys"
)

func init() {
	for _, name := range []string{"serve-https", "us-serve-https", "serve-tls-tcp", "us-serve-tls-tcp"} {
		var userspace []int
		if strings.HasPrefix(name, "us-") {
			userspace = []int{1}
		}
		register(scenarioDef{name: name, nodes: 2, userspace: userspace, setup: certDNSSetup, run: withACME(serveTLS)})
	}
}

func serveTLS(r scenarioRun, authority *certAuthority) error {
	ctx, cancel := context.WithTimeout(r.ctx, 90*time.Second)
	defer cancel()
	a, b := r.nodes[0], r.nodes[1]
	ca := authority.ca.RootPEM()
	root := filepath.Join(b.dir, "ca.pem")
	if err := os.WriteFile(root, ca, 0644); err != nil {
		return err
	}
	server := sys.InNetns(ctx, b.netns(), "python3", "-u", "-c", serveTLSBackend, filepath.Join(b.dir, "certs"))
	line, _, stop, err := startReady(server)
	if err != nil {
		return err
	}
	defer stop()
	ports := strings.Fields(line)
	if len(ports) != 3 {
		return fail("backend ports: %s", line)
	}
	s := newServeClient(r, b)
	defer s.client.transport.CloseIdleConnections()
	handlers := map[string]map[string]string{
		"/":        {"Proxy": "http://127.0.0.1:" + ports[0]},
		"/secure/": {"Proxy": "https+insecure://127.0.0.1:" + ports[1]},
	}
	https := strings.HasSuffix(r.name, "serve-https")
	if https {
		address, stopH2, err := startServeH2Backend(b.netns())
		if err != nil {
			return err
		}
		defer stopH2()
		handlers["/h2/"] = map[string]string{"Proxy": "http://" + address}
		handlers["/broken/"] = map[string]string{"Proxy": "http://127.0.0.1:1"}
	}
	cfg := map[string]any{"TCP": map[string]any{"8443": map[string]bool{"HTTPS": true},
		"8444": map[string]any{"TCPForward": "127.0.0.1:" + ports[2], "TerminateTLS": "node1.tail.test"}},
		"Web": map[string]any{"node1.tail.test:8443": map[string]any{"Handlers": handlers}}}
	data, _ := json.Marshal(cfg)
	code, body, _, err := s.request(ctx, "POST", string(data), "")
	if err != nil || code != 200 {
		return fail("TLS config: %d %s %v", code, body, err)
	}
	state, err := b.status(ctx)
	if err != nil {
		return err
	}
	for _, ip := range state.Self.TailscaleIPs {
		out, err := sys.InNetns(ctx, a.netns(), "python3", "-u", "-c", serveTLSProbe, ip, root, r.name).CombinedOutput()
		if err != nil {
			return fail("TLS probe: %v %s", err, out)
		}
		r.record("serve.tls", strings.TrimSpace(string(out)))
	}
	if https {
		if err := probeServeH2(ctx, r, state.Self.TailscaleIPs[0], ca); err != nil {
			return err
		}
	}
	if authority.ca.Issued() != 1 {
		return fail("initial certificate was not reused")
	}
	ip := state.Self.TailscaleIPs[0]
	if err := serveTLSExpired(ctx, r, authority, root, ip); err != nil {
		return err
	}
	return serveTLSMemory(ctx, r, root, ip, ca, https)
}

// serveTLSExpired replaces node1's certificate on disk with an expired copy and checks
// that the next handshake reissues it through ACME.
func serveTLSExpired(ctx context.Context, r scenarioRun, authority *certAuthority, root, ip string) error {
	a, b := r.nodes[0], r.nodes[1]
	certPath := filepath.Join(b.dir, "certs", "node1.tail.test.crt")
	cert, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	expired, err := authority.ca.Expired(cert)
	if err != nil {
		return err
	}
	if err = os.WriteFile(certPath, expired, 0644); err != nil {
		return err
	}
	out, err := sys.InNetns(ctx, a.netns(), "python3", "-u", "-c", serveTLSProbe, ip, root, r.name).CombinedOutput()
	if err != nil {
		return fail("expired certificate: %v %s", err, out)
	}
	if authority.ca.Issued() != 2 {
		return fail("expired certificate was not replaced")
	}
	r.record("serve.tls.expired", "expired disk certificate replaced through ACME")

	return nil
}

// serveTLSMemory measures node1's RSS while 16 TLS connections are held open, then, over
// HTTPS, while HTTP/2 sessions hold uploads and downloads under backpressure.
func serveTLSMemory(ctx context.Context, r scenarioRun, root, ip string, ca []byte, https bool) error {
	a, b := r.nodes[0], r.nodes[1]
	if b.memory == nil {
		return nil
	}
	before, err := certRSS(b, "serve-before")
	if err != nil {
		return err
	}
	load := sys.InNetns(ctx, a.netns(), "python3", "-u", "-c", serveTLSLoad, ip, root)
	_, _, stopLoad, err := startReady(load)
	if err != nil {
		return err
	}
	defer stopLoad()
	after, err := certRSS(b, "serve-held16")
	if err != nil {
		return err
	}
	fmt.Printf("serve TLS memory: idle=%d held16=%d kB; per-connection=%d bytes\n", before, after, (after-before)*1024/16)
	stopLoad()
	if !https {
		return nil
	}
	const sessions, downloads = 4, 7
	stopH2, err := holdServeH2(ctx, a.netns(), ip, ca, sessions, downloads)
	if err != nil {
		return err
	}
	defer stopH2()
	held, err := certRSS(b, "serve-h2held")
	if err != nil {
		return err
	}
	fmt.Printf("serve TLS memory: %d HTTP/2 sessions of %d held streams=%d kB\n", sessions, downloads+1, held)
	return nil
}

//go:embed scripts/serve_tls_backend.py
var serveTLSBackend string

//go:embed scripts/serve_tls_probe.py
var serveTLSProbe string

//go:embed scripts/serve_tls_load.py
var serveTLSLoad string
