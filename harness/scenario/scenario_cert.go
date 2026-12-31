// Prove certificate issuance and LocalAPI behavior against the pinned fake CA.

package scenario

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"subscale/harness/sys"
	"sync"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest/natlab/vnet"
)

func init() {
	register(scenarioDef{name: "cert", nodes: 1, run: withACME(certScenario)},
		scenarioDef{name: "omit-acme", nodes: 1, byName: true, run: bodyRun(omittedACME)})
}

// withACME serves a test ACME CA, points every node's daemon at it, and passes
// it to body.
func withACME(body func(scenarioRun, *certAuthority) error) preparedRun {
	return func(r *scenarioRun) (bodyRun, error) {
		ca, err := prepareCert(r.t)
		if err != nil {
			return nil, err
		}
		r.nodeEnv = append(r.nodeEnv, "TS_DEBUG_ACME_DIRECTORY_URL="+ca.url+"/directory", "TS_PERMIT_CERT_UID=65534")
		return func(r scenarioRun) error { return body(r, ca) }, nil
	}
}

// certDNSSetup turns on MagicDNS with node1's name as a cert domain.
func certDNSSetup(r *scenarioRun) error {
	if err := r.t.magicDNSConfig(); err != nil {
		return err
	}
	r.t.control.DNSConfig.CertDomains = []string{"node1.tail.test"}
	return nil
}

type certAuthority struct {
	ca  *vnet.UTSACME
	url string
}

func prepareCert(t *topology) (*certAuthority, error) {
	var mu sync.Mutex
	records := map[string]string{}
	t.control.OnSetDNS = func(req *tailcfg.SetDNSRequest) error {
		if req.Type != "TXT" {
			return fmt.Errorf("wrong DNS type %q", req.Type)
		}
		mu.Lock()
		defer mu.Unlock()
		records[req.Name] = req.Value
		return nil
	}
	// The CA needs its own URL, so it becomes the handler once the server listens.
	server, err := sys.ListenServer(bridgeIP, nil)
	if err != nil {
		return nil, err
	}
	url := "http://" + server.Listener.Addr().String()
	ca := vnet.NewUTSACME(url, func(name string) []string {
		mu.Lock()
		defer mu.Unlock()
		if v := records[name]; v != "" {
			return []string{v}
		}
		return nil
	})
	server.Config.Handler = ca
	server.Start()
	t.cleanup = append(t.cleanup, server.Close)
	return &certAuthority{ca, url}, nil
}
func certScenario(r scenarioRun, authority *certAuthority) error {
	n := r.nodes[0]
	ctx, cancel := context.WithTimeout(r.ctx, 45*time.Second)
	defer cancel()
	r.ctx = ctx
	for _, args := range [][]string{{"cert", "node0.tail.test"}, {"cert", "bad/name"}} {
		out, stderr, code, err := n.cli(ctx, args...)
		r.record("cert.no-https", cliStreams{Exit: code, Stdout: out, Stderr: stderr})
		if err != nil || code != 1 {
			return fail("cert no-https: %v %d", err, code)
		}
	}
	domain, err := awaitCertDomain(ctx, r.t, n)
	if err != nil {
		return err
	}
	finishMemory, err := watchCertMemory(n)
	if err != nil {
		return err
	}
	defer finishMemory()
	certfile, keyfile := filepath.Join(n.dir, "public.crt"), filepath.Join(n.dir, "private.key")
	cli := func(flags ...string) error {
		args := append([]string{"cert", "--cert-file=" + certfile, "--key-file=" + keyfile}, flags...)
		args = append(args, domain)
		out, stderr, code, err := n.cli(ctx, args...)
		r.record("cert.cli", cliOutput{Exit: code, Stdout: out})
		if err != nil || code != 0 {
			return fail("cert CLI: %d %s %s %v", code, out, stderr, err)
		}
		return nil
	}
	if err := cli(); err != nil {
		return err
	}
	if err := recordClientMetrics(r, n, "cert-metrics", func(name string) bool {
		return strings.HasPrefix(name, "cert_acme_") || strings.HasPrefix(name, "controlclient_setdns")
	}); err != nil {
		return err
	}
	cert, err := os.ReadFile(certfile)
	if err != nil {
		return err
	}
	private, err := os.ReadFile(keyfile)
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(cert, private)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(authority.ca.RootPEM())
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: domain, Roots: roots}); err != nil {
		return err
	}
	for path, mode := range map[string]os.FileMode{
		certfile: 0644, keyfile: 0600, filepath.Join(n.dir, "certs"): 0700,
		filepath.Join(n.dir, "certs", domain+".crt"): 0644, filepath.Join(n.dir, "certs", domain+".key"): 0600,
		filepath.Join(n.dir, "certs", "acme-account.key.pem"): 0600,
	} {
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != mode {
			return fail("cert mode %s: %v %v", path, st, err)
		}
	}
	r.record("cert.files", "P-256 key, valid chain and storage/file permissions")
	if err := cli(); err != nil {
		return err
	}
	if authority.ca.Issued() != 1 {
		return fail("cert not reused")
	}
	if err := checkCertLocalAPI(r, n, domain, cert, private); err != nil {
		return err
	}
	if err := cli("--min-validity=25h"); err != nil {
		return err
	}
	if authority.ca.Issued() != 2 {
		return fail("min-validity did not renew")
	}
	r.record("cert.localapi", "cert/crt/key/pair bytes match; min-validity renews")
	if err := finishMemory(); err != nil {
		return err
	}
	return certServeDemo(r, n, domain, authority.ca.RootPEM())
}

func certServeDemo(r scenarioRun, n *node, domain string, roots []byte) error {
	const addr = "127.0.0.1:8443"
	const hello = "<h1>Hello from Tailscale</h1>It works."
	if err := recordCLI(r, n, "cert", "--serve-demo", addr, "extra"); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.ctx, 6*time.Second)
	defer cancel()
	args := []string{"cert", "--serve-demo", addr}
	cmd := n.cliCommand(ctx, 0, args...)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Start(); err != nil {
		return err
	}
	defer stopProcess(cmd)
	log := bufio.NewReader(stderr)
	start, err := log.ReadString('\n')
	if err != nil || !strings.HasSuffix(start, "running TLS server on "+addr+" ...\n") {
		return fail("cert --serve-demo startup: %q, %v", start, err)
	}
	rootPath := filepath.Join(n.dir, "demo-ca.pem")
	if err := os.WriteFile(rootPath, roots, 0644); err != nil {
		return err
	}
	var body []byte
	if err := sys.WaitForDelay(ctx, func() (bool, error) {
		probe := sys.InNetns(ctx, n.netns(), "curl", "--silent", "--show-error", "--fail",
			"--noproxy", "*", "--cacert", rootPath, "--resolve", domain+":8443:127.0.0.1",
			"https://"+domain+":8443/demo")
		var probeErr error
		body, probeErr = probe.CombinedOutput()
		return probeErr == nil, nil
	}, 20*time.Millisecond); err != nil {
		return fail("cert --serve-demo HTTPS: %q: %v", body, err)
	}
	if string(body) != hello {
		return fail("cert --serve-demo body: %q", body)
	}
	r.record("cert.demo-body", string(body))
	short, _, _ := strings.Cut(domain, ".")
	redirect := sys.InNetns(ctx, n.netns(), "curl", "--silent", "--show-error",
		"--noproxy", "*", "--cacert", rootPath, "--resolve", domain+":8443:127.0.0.1",
		"--header", "Host: "+short, "--write-out", "\n%{http_code}",
		"https://"+domain+":8443/demo?drop=yes")
	body, err = redirect.CombinedOutput()
	if err != nil || !strings.HasSuffix(string(body), "\n307") {
		return fail("cert --serve-demo redirect: %q: %v", body, err)
	}
	r.record("cert.demo-redirect", string(body))
	if err := recordCLI(r, n, args...); err != nil {
		return err
	}
	if err := cmd.Process.Kill(); err != nil {
		return err
	}
	code, err := processExitCode(cmd.Wait())
	if err != nil {
		return err
	}
	r.record("cert.demo", cliResult{Args: args, Exit: code, Stdout: stdout.String(), Stderr: start})
	return nil
}

func omittedACME(r scenarioRun) error {
	n := r.nodes[0]
	for _, path := range []string{"cert/node0.tail.test", "set-dns?name=x&value=y"} {
		for _, method := range []string{"GET", "POST"} {
			if err := recordAPI(r, n, method, path, `{}`); err != nil {
				return err
			}
		}
	}
	return recordCLI(r, n, "cert", "node0.tail.test")
}

func awaitCertDomain(ctx context.Context, t *topology, n *node) (string, error) {
	if err := t.magicDNSConfig(); err != nil {
		return "", err
	}
	t.control.MagicDNSDomain = "test-tail.ts.net"
	nodeKey, err := n.nodeKey(ctx)
	if err != nil {
		return "", err
	}
	dns := t.control.DNSConfig
	dns.CertDomains = []string{"node0." + t.control.MagicDNSDomain}
	if !t.control.AddRawMapResponse(nodeKey, &tailcfg.MapResponse{DNSConfig: dns}) {
		return "", fail("inject cert domains")
	}
	domain := dns.CertDomains[0]
	err = sys.WaitForDelay(ctx, func() (bool, error) {
		text, err := n.localAPI(ctx, "/localapi/v0/cert-domains")
		return strings.Contains(text, domain), err
	}, 20*time.Millisecond)
	return domain, err
}

func checkCertLocalAPI(r scenarioRun, n *node, domain string, cert, private []byte) error {
	for _, typ := range []string{"cert", "crt", "key", "pair", "bad"} {
		code, body, err := n.localAPIRequest(r.ctx, "GET", "/localapi/v0/cert/"+domain+"?type="+typ, "")
		if err != nil {
			return err
		}
		want := cert
		if typ == "key" {
			want = private
		}
		if typ == "pair" {
			want = append(append([]byte{}, private...), cert...)
		}
		if typ == "bad" {
			r.record("cert.type-error", localAPICode{Code: code, Body: body})
			if code != 400 {
				return fail("invalid cert type status")
			}
		} else if code != 200 || !bytes.Equal([]byte(body), want) {
			return fail("cert %s mismatch %d", typ, code)
		}
	}
	for _, path := range []string{"wrong.test?type=pair", domain + "?min_validity=nonsense"} {
		code, body, err := n.localAPIRequest(r.ctx, "GET", "/localapi/v0/cert/"+path, "")
		if err != nil {
			return err
		}
		r.record("cert.error", localAPICode{Code: code, Body: body})
	}
	stdout, stderr, code, err := n.cliAs(r.ctx, 65533, "debug", "localapi", "GET", "/localapi/v0/cert/"+domain)
	if err != nil || code != 1 || !strings.Contains(stdout, "cert access denied") {
		return fail("unprivileged cert access: %d %s %s %v", code, stdout, stderr, err)
	}
	r.record("cert.denied", cliStreams{Exit: code, Stdout: stdout, Stderr: stderr})
	stdout, stderr, code, err = n.cliAs(r.ctx, 65534, "cert", "--cert-file=-", domain)
	if err != nil || code != 0 || stdout != string(cert) || stderr != "" {
		return fail("cert-only uid: %d %s %v", code, stderr, err)
	}
	r.record("cert.permissions", "cert-only UID reads cert to stdout")
	return nil
}
