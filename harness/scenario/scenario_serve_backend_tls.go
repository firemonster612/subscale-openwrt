// Compare both front HTTP versions against TLS backends with and without HTTP/2.

package scenario

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "serve-backend-tls", nodes: 2, matrix: matrixPairings,
		setup: certDNSSetup, run: withACME(serveBackendTLS)})
}

const serveBackendPayload = "streamed-body\n"

func serveBackendTLS(r scenarioRun, authority *certAuthority) error {
	ctx, cancel := context.WithTimeout(r.ctx, 35*time.Second)
	defer cancel()
	a, b := r.nodes[0], r.nodes[1]
	var h2Dials atomic.Int32
	for _, version := range []int{1, 2} {
		server, err := startServeBackendTLS(b.netns(), version, &h2Dials)
		if err != nil {
			return err
		}
		defer server.Close()
		target := strings.Replace(server.URL, "https://", "https+insecure://", 1)
		mount := fmt.Sprintf("/h%d", version)
		out, stderr, code, err := b.cli(ctx, "serve", "--bg", "--https=8443", "--set-path="+mount, target)
		if err != nil || code != 0 {
			return fail("configure TLS backend: %d %s %s %v", code, out, stderr, err)
		}
	}
	state, err := b.status(ctx)
	if err != nil {
		return err
	}
	for _, front := range []int{1, 2} {
		tr := serveH2Transport(a.netns(), state.Self.TailscaleIPs[0], "8443", authority.ca.RootPEM())
		tr.Protocols.SetHTTP1(front == 1)
		tr.Protocols.SetHTTP2(front == 2)
		defer tr.CloseIdleConnections()
		for _, back := range []int{1, 2} {
			if err := probeServeBackendTLS(ctx, r, &http.Client{Transport: tr}, front, back); err != nil {
				return err
			}
		}
	}
	if got := h2Dials.Load(); got != 1 {
		return fail("HTTP/2 backend TLS handshakes: got %d, want 1", got)
	}
	return nil
}

func startServeBackendTLS(ns string, version int, h2Dials *atomic.Int32) (*httptest.Server, error) {
	var ln net.Listener
	if err := sys.InNetnsThread(ns, func() error {
		var err error
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
		return err
	}); err != nil {
		return nil, err
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(echoServeBackendTLS))
	server.Listener.Close()
	server.Listener = ln
	server.EnableHTTP2 = version == 2
	server.TLS = &tls.Config{NextProtos: []string{"http/1.1"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if !slices.Equal(hello.SupportedProtos, []string{"h2", "http/1.1"}) {
				return nil, fmt.Errorf("unexpected backend ALPN offer %v", hello.SupportedProtos)
			}
			if version == 2 {
				h2Dials.Add(1)
			}
			return nil, nil
		}}
	if version == 2 {
		server.TLS.NextProtos = []string{"h2", "http/1.1"}
	}
	server.StartTLS()
	return server, nil
}

func echoServeBackendTLS(w http.ResponseWriter, req *http.Request) {
	upload, err := io.ReadAll(req.Body)
	_, declared := req.Trailer["Upload-Checksum"]
	if err != nil || string(upload) != strings.Repeat(serveBackendPayload, 8192) ||
		!declared || req.Trailer.Get("Upload-Checksum") != "" ||
		req.Host != "node1.tail.test:8443" || req.Header.Get("X-Probe") != "backend" {
		http.Error(w, "unexpected proxy request", http.StatusBadRequest)
		return
	}
	w.Header().Set("Link", serveH2Link)
	w.WriteHeader(http.StatusEarlyHints)
	w.Header().Del("Link")
	w.Header().Set("Trailer", "Response-Checksum")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Backend-Protocol", req.Proto)
	w.Header().Set("X-Backend-ALPN", req.TLS.NegotiatedProtocol)
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(upload)
	w.Header().Set("Response-Checksum", "complete")
}

func probeServeBackendTLS(ctx context.Context, r scenarioRun, client *http.Client, front, back int) error {
	hints := make(chan string, 1)
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
			if code == http.StatusEarlyHints {
				hints <- header.Get("Link")
			}
			return nil
		},
	})
	url := fmt.Sprintf("https://node1.tail.test:8443/h%d/echo", back)
	body := io.NopCloser(strings.NewReader(strings.Repeat(serveBackendPayload, 8192)))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, body)
	if err != nil {
		return err
	}
	req.Trailer = http.Header{"Upload-Checksum": nil}
	if front == 2 || back == 2 {
		req.Trailer.Set("Upload-Checksum", "incoming-only")
	}
	req.Header.Set("X-Probe", "backend")
	resp, err := client.Do(req)
	if err != nil {
		return fail("front HTTP/%d to backend HTTP/%d: %v", front, back, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	var hint string
	select {
	case hint = <-hints:
	default:
	}
	wantProto, wantALPN := "HTTP/1.1", "http/1.1"
	if back == 2 {
		wantProto, wantALPN = "HTTP/2.0", "h2"
	}
	proto, alpn := resp.Header.Get("X-Backend-Protocol"), resp.Header.Get("X-Backend-ALPN")
	if err != nil || resp.StatusCode != 201 || resp.ProtoMajor != front ||
		proto != wantProto || alpn != wantALPN || hint != serveH2Link ||
		resp.Trailer.Get("Response-Checksum") != "complete" ||
		string(data) != strings.Repeat(serveBackendPayload, 8192) {
		return fail("front HTTP/%d to backend HTTP/%d: %s %s, backend %q ALPN %q, hint %q, %d bytes, trailer %v, %v",
			front, back, resp.Proto, resp.Status, proto, alpn, hint, len(data), resp.Trailer, err)
	}
	r.record("serve.backend.tls", fmt.Sprintf("%s front, %s backend via %s, %d bytes and trailer", resp.Proto, proto, alpn, len(data)))
	return nil
}
