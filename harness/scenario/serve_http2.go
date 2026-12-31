// Exercise multiplexed HTTPS requests through Serve's HTTP/1.1 reverse proxy.

package scenario

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"strings"

	"subscale/harness/sys"
)

func serveH2Transport(ns, ip, port string, root []byte) *http.Transport {
	certs := x509.NewCertPool()
	certs.AppendCertsFromPEM(root)
	p := new(http.Protocols)
	p.SetHTTP2(true)
	return &http.Transport{
		Protocols:       p,
		TLSClientConfig: &tls.Config{RootCAs: certs},
		DialContext: func(ctx context.Context, _ string, _ string) (conn net.Conn, err error) {
			err = sys.InNetnsThread(ns, func() error {
				conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(ip, port))
				return err
			})
			return
		},
	}
}

func startServeH2Backend(ns string) (string, func() error, error) {
	var ln net.Listener
	err := sys.InNetnsThread(ns, func() error {
		var err error
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
		return err
	})
	if err != nil {
		return "", nil, err
	}
	server := &http.Server{Handler: http.HandlerFunc(handleServeH2Backend)}
	go func() { _ = server.Serve(ln) }()
	return ln.Addr().String(), server.Close, nil
}

// serveH2Link is the Link a 103 Early Hints carries ahead of the final response.
const serveH2Link = "</style.css>; rel=preload"

// serveH2LongTrailer is longer than an HTTP/1.1 parser's 1 KiB line.
var serveH2LongTrailer = strings.Repeat("t", 1536)

func handleServeH2Backend(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor != 1 || r.Host != "unrelated.invalid" ||
		r.Header.Get("X-Forwarded-Proto") != "https" ||
		r.Header.Get("X-Forwarded-Host") != r.Host ||
		r.Header.Get("X-Forwarded-For") == "forged" || r.Header.Get("X-Forwarded-For") == "" ||
		r.Header.Get("Tailscale-User-Login") == "forged" {
		http.Error(w, "invalid proxy request", http.StatusBadRequest)
		return
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, r.Body); err != nil || r.Trailer.Get("X-Final-Note") != "" {
		http.Error(w, "incomplete upload", http.StatusBadRequest)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/hints") {
		w.Header().Set("Link", serveH2Link)
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		_, _ = io.WriteString(w, "hinted")
		return
	}
	w.Header().Set("Trailer", "X-Body-Hash, X-Long")
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = io.WriteString(w, strings.Repeat("response\n", 16000))
	w.Header().Set("X-Body-Hash", fmt.Sprintf("%x", hash.Sum(nil)))
	w.Header().Set("X-Long", serveH2LongTrailer)
}

func probeServeH2(ctx context.Context, r scenarioRun, ip string, ca []byte) error {
	tr := serveH2Transport(r.nodes[0].netns(), ip, "8443", ca)
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}
	payload := bytes.Repeat([]byte("request\n"), 16000)
	if err := serveH2Exchange(ctx, client, payload); err != nil {
		return err
	}
	const simultaneous = 12
	results := make(chan error, simultaneous)
	for range simultaneous {
		go func() { results <- serveH2Exchange(ctx, client, nil) }()
	}
	var first error
	for range simultaneous {
		if err := <-results; first == nil {
			first = err
		}
	}
	if first != nil {
		return first
	}
	if err := serveH2Hints(ctx, client); err != nil {
		return err
	}
	if err := probeServeH2Cipher(ctx, r, ip, ca); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://node1.tail.test:8443/broken/", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil || resp.StatusCode != 502 || resp.ProtoMajor != 2 {
		return fail("HTTP/2 backend failure: %s %s %v", resp.Proto, resp.Status, err)
	}
	r.record("serve.h2", "HTTP/2 to HTTP/1.1, forwarded headers, large upload and download, trailers up to 1.5 KiB, "+
		"12 concurrent requests, 103 Early Hints, and backend failure")
	return nil
}

func serveH2Exchange(ctx context.Context, client *http.Client, payload []byte) error {
	req, err := http.NewRequestWithContext(ctx, "POST", "https://node1.tail.test:8443/h2/", io.NopCloser(bytes.NewReader(payload)))
	if err != nil {
		return err
	}
	req.Host = "unrelated.invalid"
	if len(payload) != 0 {
		req.Trailer = http.Header{"X-Final-Note": {"sent"}}
	}
	req.Header.Set("X-Forwarded-For", "forged")
	req.Header.Set("X-Forwarded-Host", "forged")
	req.Header.Set("X-Forwarded-Proto", "forged")
	req.Header.Set("Tailscale-User-Login", "forged")
	resp, err := client.Do(req)
	if err != nil {
		return fail("HTTP/2 exchange: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.ProtoMajor != 2 || resp.StatusCode != 200 ||
		string(body) != strings.Repeat("response\n", 16000) ||
		resp.Trailer.Get("X-Body-Hash") != fmt.Sprintf("%x", sha256.Sum256(payload)) ||
		resp.Trailer.Get("X-Long") != serveH2LongTrailer {
		return fail("HTTP/2 exchange: %s %s %d bytes, trailer %q: %v", resp.Proto, resp.Status,
			len(body), resp.Trailer.Get("X-Body-Hash"), err)
	}
	return nil
}

// serveH2Hints checks that a backend's 103 Early Hints reaches the client with its Link.
func serveH2Hints(ctx context.Context, client *http.Client) error {
	var link string
	trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
		if code == http.StatusEarlyHints {
			link = h.Get("Link")
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), "GET", "https://node1.tail.test:8443/h2/hints", nil)
	if err != nil {
		return err
	}
	req.Host = "unrelated.invalid"
	resp, err := client.Do(req)
	if err != nil {
		return fail("HTTP/2 early hints: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || string(body) != "hinted" || link != serveH2Link {
		return fail("HTTP/2 early hints: %s %q, Link %q: %v", resp.Status, body, link, err)
	}
	return nil
}
