// Exercise HTTPS DNS forwarding, HTTP negotiation, reuse, bootstrap and failures.

package scenario

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/logger"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "magicdns-doh", nodes: 1, setup: magicDNSDoHSetup, acceptDNS: true, run: bodyRun(magicDNSDoH)})
}

func magicDNSDoHSetup(r *scenarioRun) error {
	return r.t.magicDNSDoHConfig(r.out)
}

// Both daemons load the same test root through their root-bundle override.
func (t *topology) magicDNSDoHConfig(out string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "DoH test root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"doh.test"}, IPAddresses: []net.IP{net.ParseIP(bridgeIP)}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		return err
	}
	roots := filepath.Join(out, "doh-roots.pem")
	if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		return err
	}
	old, present := os.LookupEnv("SSL_CERT_FILE")
	if err := os.Setenv("SSL_CERT_FILE", roots); err != nil {
		return err
	}
	t.cleanup = append(t.cleanup, func() {
		if present {
			os.Setenv("SSL_CERT_FILE", old)
		} else {
			os.Unsetenv("SSL_CERT_FILE")
		}
	})
	handler := &dohTestHandler{
		connections: map[string]map[string]bool{},
		goawaySeen:  map[string]bool{},
		draining:    make(chan struct{}),
		retried:     make(chan struct{}),
	}
	urls := []string{}
	for _, h2 := range []bool{true, false} {
		s, err := sys.ListenServer(bridgeIP, handler)
		if err != nil {
			return err
		}
		s.EnableHTTP2 = h2
		s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
		s.Config.ErrorLog = logger.StdLogger(logger.Discard)
		s.Config.ConnContext = dohConnContext
		s.StartTLS()
		t.cleanup = append(t.cleanup, func() { s.CloseClientConnections(); s.Close() })
		urls = append(urls, s.URL+"/dns-query")
	}
	bootstrap := strings.Replace(urls[1], bridgeIP, "doh.test", 1)
	fallback, err := t.dnsAuthority(answerA(83))
	if err != nil {
		return err
	}
	t.control.MagicDNSDomain = "tail.test"
	t.control.DNSConfig = &tailcfg.DNSConfig{Proxied: true, Domains: []string{"tail.test"}, Resolvers: []*dnstype.Resolver{{Addr: urls[0]}}}
	t.control.DNSConfig.Routes = map[string][]*dnstype.Resolver{
		"fivebootstrap.test": {{
			Addr: bootstrap,
			BootstrapResolution: []netip.Addr{
				netip.MustParseAddr("127.0.0.2"),
				netip.MustParseAddr("127.0.0.3"),
				netip.MustParseAddr("127.0.0.4"),
				netip.MustParseAddr("127.0.0.5"),
				netip.MustParseAddr(bridgeIP),
			},
		}},
		"http1.test":       {{Addr: bootstrap, BootstrapResolution: []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr(bridgeIP)}}},
		"draining.test":    {{Addr: urls[0] + "/draining"}},
		"nobootstrap.test": {{Addr: bootstrap}},
		"fallback.test":    {{Addr: urls[0]}, {Addr: fallback}},
		"untrusted.test":   {{Addr: strings.Replace(urls[1], bridgeIP, "wrong.test", 1), BootstrapResolution: []netip.Addr{netip.MustParseAddr(bridgeIP)}}},
	}
	for i := 0; i < 5; i++ {
		t.control.DNSConfig.Routes[fmt.Sprintf("pool%d.test", i)] = []*dnstype.Resolver{{Addr: fmt.Sprintf("%s/pool%d", urls[0], i)}}
	}

	return nil
}

type dohTestHandler struct {
	mu                sync.Mutex
	connections       map[string]map[string]bool
	goawaySeen        map[string]bool
	draining, retried chan struct{}
}

func (h *dohTestHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.Header.Get("Content-Type") != "application/dns-message" ||
		r.Header.Get("Accept") != "application/dns-message" || !strings.HasPrefix(r.UserAgent(), "tailscaled/") ||
		r.TLS.Version != tls.VersionTLS13 {
		http.Error(w, "wrong DoH request", 400)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 2049))
	var msg dnsmessage.Message
	if err != nil || len(raw) > 2048 || msg.Unpack(raw) != nil || len(msg.Questions) != 1 {
		http.Error(w, "bad DNS", 400)
		return
	}
	h.mu.Lock()
	if h.connections[r.Proto] == nil {
		h.connections[r.Proto] = map[string]bool{}
	}
	h.connections[r.Proto][r.RemoteAddr] = true
	h.mu.Unlock()
	name := msg.Questions[0].Name.String()
	h.mu.Lock()
	first := !h.goawaySeen[name]
	h.goawaySeen[name] = true
	h.mu.Unlock()
	last := uint32(0)
	if name == "drain.draining.test." {
		close(h.draining)
		select {
		case <-h.retried:
		case <-r.Context().Done():
			return
		}
	}
	if name == "ready.draining.test." {
		<-h.draining
	}
	if name == "goaway.draining.test." {
		last = 3 // Drain is stream 1; the readiness response is stream 3.
		if !first {
			close(h.retried)
		}
	}
	if first && strings.HasPrefix(name, "goaway.") && dohGoaway(r, last) {
		return
	}
	if dohErrorHeaders(w, r, name) {
		return
	}
	if strings.HasPrefix(name, "cancel.") {
		select {
		case <-time.After(200 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
	}
	if strings.HasPrefix(name, "parallel.") {
		// Delay the response on the monotonic clock so parallel DNS requests overlap.
		time.Sleep(50 * time.Millisecond)
	}
	h.writeResponse(w, r, &msg, name)
}

func (h *dohTestHandler) writeResponse(w http.ResponseWriter, r *http.Request, msg *dnsmessage.Message, name string) {
	if strings.HasPrefix(name, "failed.") {
		http.Error(w, "upstream failed", http.StatusServiceUnavailable)
		return
	}
	if strings.HasPrefix(name, "wrongtype.") {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("bad"))
		return
	}
	if strings.HasPrefix(name, "close.") {
		w.Header().Set("Connection", "close")
	}
	msg.Response, msg.RecursionAvailable = true, true
	if strings.HasPrefix(name, "wrongid.") {
		msg.ID = 0x5678
	}
	if strings.HasPrefix(name, "requestid.") {
		msg.ID ^= 0x4444
	}
	msg.Additionals = nil
	if strings.HasPrefix(name, "refused.") {
		msg.RCode = dnsmessage.RCodeRefused
	} else {
		octet := byte(82)
		if strings.HasPrefix(name, "reuse.") {
			h.mu.Lock()
			octet = byte(len(h.connections[r.Proto]))
			h.mu.Unlock()
		}
		msg.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30},
			Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, octet}},
		}}
	}
	if strings.HasPrefix(name, "large.") {
		count, _ := strconv.Atoi(strings.Split(name, ".")[1])
		answer := msg.Answers[0]
		for len(msg.Answers) < count {
			msg.Answers = append(msg.Answers, answer)
		}
	}
	body, err := msg.Pack()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if strings.HasPrefix(name, "large.4093.") && err == nil {
		last := &msg.Answers[len(msg.Answers)-1]
		last.Header.Type = dnsmessage.TypeTXT
		last.Body = &dnsmessage.TXTResource{TXT: []string{strings.Repeat("x", 65535-len(body)+3)}}
		body, err = msg.Pack()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
	}
	w.Header().Set("Content-Type", "application/dns-message")
	if strings.HasPrefix(name, "eof.") && r.ProtoMajor == 1 {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprint(rw, "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nConnection: close\r\n\r\n")
		rw.Write(body)
		rw.Flush()
		return
	}
	w.Write(body)
}

func magicDNSDoH(r scenarioRun) error {
	n := r.nodes[0]
	for _, transport := range []string{"+notcp", "+tcp"} {
		for _, name := range []string{
			"external.test",
			"again.external.test",
			"answer.http1.test",
			"again.http1.test",
			"reuse.external.test",
			"reuse.http1.test",
			"failed.external.test",
			"failed.fallback.test",
			"wrongtype.external.test",
			"refused.external.test",
			"answer.nobootstrap.test",
			"close.http1.test",
			"afterclose.http1.test",
			"answer.untrusted.test",
		} {
			lines, err := magicDNSQuery(r.ctx, n, "100.100.100.100", transport, [2]string{name, "A"})
			if err != nil {
				return err
			}
			r.record(transport+"."+name, lines)
			if strings.HasPrefix(name, "external.") && !strings.Contains(strings.Join(lines, " "), "192.0.2.82") {
				return fail("DoH did not return the backend answer")
			}
		}
	}
	for i := 0; i < 8; i++ {
		lines, err := magicDNSQuery(r.ctx, n, "100.100.100.100", "+notcp", [2]string{fmt.Sprintf("cancel.%d.fallback.test", i), "A"})
		if err != nil {
			return err
		}
		r.record(fmt.Sprintf("canceled.%d", i), lines)
	}

	var wg sync.WaitGroup
	replies := make([][]string, 8)
	failures := make([]error, 8)
	for i := range replies {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			replies[i], failures[i] = magicDNSQuery(r.ctx, n, "100.100.100.100", "+notcp", [2]string{fmt.Sprintf("parallel.%d.external.test", i), "A"})
		}(i)
	}
	wg.Wait()
	for i := range replies {
		if failures[i] != nil {
			return failures[i]
		}
		r.record(fmt.Sprintf("parallel.%d", i), replies[i])
	}

	return nil
}
