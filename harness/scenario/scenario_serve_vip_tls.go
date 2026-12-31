// Compare HTTPS, TLS-terminated TCP and startup renewal over assigned VIPs.

package scenario

import (
	"bytes"
	"context"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"subscale/harness/sys"
	"tailscale.com/tailcfg"
)

const vipHTTPSName = "db.tail.test"
const vipTCPName = "tcp.tail.test"
const vipEchoPort = "4210"

func init() {
	register(scenarioDef{name: "serve-vip-tls", nodes: 2, setup: vipTLSSetup, run: preparedRun(vipTLSRun)},
		scenarioDef{name: "us-serve-vip-tls", nodes: 2, userspace: []int{1}, setup: vipTLSSetup, run: preparedRun(vipTLSRun)})
}

func vipTLSSetup(r *scenarioRun) error {
	if err := vipSetup(r); err != nil {
		return err
	}
	r.t.control.DNSConfig.CertDomains = []string{vipHTTPSName, vipTCPName, "node1.tail.test"}
	return nil
}

func vipTLSRun(r *scenarioRun) (bodyRun, error) {
	gate := make(chan struct{})
	release := sync.OnceFunc(func() { close(gate) })
	body, err := withACME(func(r scenarioRun, authority *certAuthority) error {
		defer release()
		return serveVIPTLS(r, authority, release)
	})(r)
	if err != nil {
		return nil, err
	}
	setDNS := r.t.control.OnSetDNS
	r.t.control.OnSetDNS = func(req *tailcfg.SetDNSRequest) error {
		select {
		case <-gate:
			return setDNS(req)
		case <-r.ctx.Done():
			return r.ctx.Err()
		}
	}
	return body, nil
}

func serveVIPTLS(r scenarioRun, authority *certAuthority, release func()) error {
	ctx, cancel := context.WithTimeout(r.ctx, 60*time.Second)
	defer cancel()
	r.ctx = ctx
	if err := routeToVIPs(r); err != nil {
		return err
	}
	b := r.nodes[1]
	ca := authority.ca.RootPEM()
	root := filepath.Join(b.dir, "ca.pem")
	if err := os.WriteFile(root, ca, 0o644); err != nil {
		return err
	}
	echo := sys.InNetns(ctx, b.netns(), "python3", "-u", "-c", serveEchoServer, filepath.Join(b.dir, "vip-echo.sock"), b.socket(), vipEchoPort)
	_, _, stop, err := startReady(echo)
	if err != nil {
		return err
	}
	defer stop()
	config := fmt.Sprintf(`{"Services":{"svc:db":{
		"TCP":{"443":{"HTTPS":true},"8444":{"TCPForward":"127.0.0.1:%s","TerminateTLS":"%s","ProxyProtocol":1}},
		"Web":{"%s:443":{"Handlers":{
			"/ok":{"Text":"service"},"/down":{"Proxy":"http://127.0.0.1:1"}
		}}}}}}`, vipEchoPort, vipTCPName, vipHTTPSName)
	s := newServeClient(r, b)
	defer s.client.transport.CloseIdleConnections()
	if _, _, err := s.expect(ctx, "POST", config, "", 200); err != nil {
		return err
	}
	if err := serveCLICommand(ctx, s, []string{"serve", "advertise", "svc:db"}); err != nil {
		return err
	}
	for _, args := range [][]string{{"serve", "status"}, {"serve", "status", "--json"}} {
		if err := recordCLI(r, b, args...); err != nil {
			return err
		}
	}
	if err := probeColdVIPTLS(r, authority, root, release); err != nil {
		return err
	}
	state, err := b.status(ctx)
	if err != nil {
		return err
	}
	for _, addr := range vipAddrs {
		if err := probeVIPTLS(r, addr, root, "https"); err != nil {
			return err
		}
		if err := probeVIPTLS(r, addr, root, "tcp", append([]string{vipEchoPort}, state.Self.TailscaleIPs...)...); err != nil {
			return err
		}
	}
	if err := probeVIPH2(ctx, r, ca); err != nil {
		return err
	}
	if err := probeVIPTLS(r, vipAddrs[0], root, "sni"); err != nil {
		return err
	}
	if err := probeVIPTLS(r, vipAddrs[0], root, "resumption"); err != nil {
		return err
	}
	if got := authority.ca.Issued(); got != 3 {
		return fail("issued %d certificates, want two configured names and one authorized alternate SNI", got)
	}
	b.stop()
	for _, name := range []string{vipHTTPSName, vipTCPName} {
		path := filepath.Join(b.dir, "certs", name+".crt")
		pem, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		expired, err := authority.ca.Expired(pem)
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, expired, 0o644); err != nil {
			return err
		}
	}
	if err := b.start(ctx, b.impl); err != nil {
		return err
	}
	if err := waitVIPIssuance(ctx, b, authority, 5); err != nil {
		return err
	}
	r.record("vip.tls.refresh", "HTTPS and TCP certificates reissued at startup before any connection")
	return nil
}

func probeVIPH2(ctx context.Context, r scenarioRun, ca []byte) error {
	tr := serveH2Transport(r.nodes[0].netns(), vipAddrs[0], "443", ca)
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+vipHTTPSName+"/ok", nil)
	if err != nil {
		return err
	}
	req.Host = "unrelated.invalid"
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.ProtoMajor != 2 || resp.StatusCode != 200 || string(body) != "service" {
		return fail("VIP HTTP/2: %s %s %q: %v", resp.Proto, resp.Status, body, err)
	}
	r.record("vip.tls.h2", "HTTP/2 routes by service name with unrelated Host")
	return nil
}

func probeColdVIPTLS(r scenarioRun, authority *certAuthority, root string, release func()) error {
	ctx, cancel := context.WithTimeout(r.ctx, 25*time.Second)
	defer cancel()
	cmd := sys.InNetns(ctx, r.nodes[0].netns(), "python3", "-u", "-c", serveVIPTLSProbe, vipAddrs[0], root, "cold")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	line, output, stop, err := startReady(cmd)
	if err != nil {
		return fail("cold VIP ClientHellos: %v %s", err, stderr.String())
	}
	defer stop()
	if strings.TrimSpace(line) != "sent both ClientHellos" || authority.ca.Issued() != 0 {
		return fail("cold VIP test expected two ClientHellos before issuance: %q", line)
	}
	release()
	line, err = output.ReadString('\n')
	if err != nil {
		stop()
		return fail("cold VIP handshakes: %v %s", err, stderr.String())
	}
	if err := cmd.Wait(); err != nil {
		return fail("cold VIP handshakes: %v %s", err, stderr.String())
	}
	r.record("vip.tls.cold", strings.TrimSpace(line))
	return nil
}

func waitVIPIssuance(ctx context.Context, n *node, authority *certAuthority, want int) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	err := sys.WaitFor(ctx, func() (bool, error) {
		for _, name := range []string{vipHTTPSName, vipTCPName} {
			data, err := os.ReadFile(filepath.Join(n.dir, "certs", name+".crt"))
			block, _ := pem.Decode(data)
			if err != nil || block == nil {
				return false, nil
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil || time.Now().After(cert.NotAfter) || cert.VerifyHostname(name) != nil {
				return false, nil
			}
		}
		return authority.ca.Issued() == want, nil
	})
	if err != nil {
		return fail("waiting for %d VIP certificates: issued %d: %v", want, authority.ca.Issued(), err)
	}
	return nil
}

func probeVIPTLS(r scenarioRun, addr, root, mode string, extra ...string) error {
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	var output []byte
	if err := sys.WaitFor(ctx, func() (bool, error) {
		args := append([]string{"python3", "-c", serveVIPTLSProbe, addr, root, mode}, extra...)
		current, err := sys.InNetns(ctx, r.nodes[0].netns(), args...).CombinedOutput()
		if len(current) > 0 {
			output = current
		}
		return err == nil, nil
	}); err != nil {
		return fail("VIP TLS %s to %s: %s: %v", mode, addr, output, err)
	}
	r.record("vip.tls."+mode, addr+" "+strings.TrimSpace(string(output)))
	return nil
}

//go:embed scripts/serve_vip_tls_probe.py
var serveVIPTLSProbe string
