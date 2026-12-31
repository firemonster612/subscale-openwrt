// Compare Serve's cleartext HTTP/2 backend transport with the pinned reference.

package scenario

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"path/filepath"
	"time"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "serve-grpc", nodes: 2, matrix: matrixPairings,
		setup: certDNSSetup, run: withACME(serveGRPC)})
}

func serveGRPC(r scenarioRun, authority *certAuthority) error {
	ctx, cancel := context.WithTimeout(r.ctx, 35*time.Second)
	defer cancel()
	a, b := r.nodes[0], r.nodes[1]
	var tcp net.Listener
	if err := sys.InNetnsThread(b.netns(), func() error {
		var err error
		tcp, err = net.Listen("tcp4", "127.0.0.1:0")
		return err
	}); err != nil {
		return err
	}
	defer tcp.Close()
	retry, err := serveGRPCRetryBackend(b.netns())
	if err != nil {
		return err
	}
	defer retry.Close()
	socket := filepath.Join(b.dir, "grpc.sock")
	unix, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer unix.Close()
	continued := make(chan struct{})
	concurrent := newServeGRPCGroup()
	backend := newServeGRPCBackend(concurrent, continued)
	defer backend.Close()
	go func() { _ = backend.Serve(tcp) }()
	go func() { _ = backend.Serve(unix) }()
	for _, target := range []struct{ mount, url string }{
		{"/tcp", "http://" + tcp.Addr().String()}, {"/unix", "unix:" + socket},
		{"/retry", "http://" + retry.Addr().String()},
	} {
		out, stderr, code, err := b.cli(ctx, "serve", "--bg", "--https=8443", "--set-path="+target.mount, target.url)
		if err != nil || code != 0 {
			return fail("configure gRPC Serve: %d %s %s %v", code, out, stderr, err)
		}
	}
	state, err := b.status(ctx)
	if err != nil {
		return err
	}
	tr := serveH2Transport(a.netns(), state.Self.TailscaleIPs[0], "8443", authority.ca.RootPEM())
	defer tr.CloseIdleConnections()
	tr.DisableCompression = true
	client := &http.Client{Transport: tr}
	if err := serveGRPCUnary(ctx, client, "/tcp"); err != nil {
		return err
	}
	if err := serveGRPCEncoding(ctx, client); err != nil {
		return err
	}
	if err := serveGRPCDeclaredTrailers(ctx, client); err != nil {
		return err
	}
	if err := serveGRPCContinue(ctx, client, continued); err != nil {
		return err
	}
	if err := serveGRPCEarlyRejection(ctx, tr); err != nil {
		return err
	}
	if err := serveGRPCBidi(ctx, client, "/tcp"); err != nil {
		return err
	}
	if err := concurrent.run(ctx, client); err != nil {
		return err
	}
	if err := serveGRPCRetries(ctx, client); err != nil {
		return err
	}
	if err := serveGRPCFallback(ctx, client); err != nil {
		return err
	}
	if err := serveGRPCUnix(ctx, b.netns(), client, backend); err != nil {
		return err
	}
	r.record("serve.grpc", "cleartext HTTP/2 unary, streaming, trailers, gzip, retries, multiplexing and Unix target TCP fallback")
	return nil
}

func newServeGRPCBackend(concurrent *serveGRPCGroup, continued <-chan struct{}) *http.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	return &http.Server{
		Protocols: protocols,
		HTTP2:     &http.HTTP2Config{MaxConcurrentStreams: grpcConcurrent},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			switch req.URL.Path {
			case "/Concurrent":
				if !concurrent.arrive(req) {
					return
				}
			case "/Gzip":
				serveGRPCGzip(w, req)
				return
			case "/Reject":
				serveGRPCRejectUpload(w, req)
				return
			case "/Continue":
				// A backend can wait to read the body and therefore never emits 100 itself.
				select {
				case <-continued:
				case <-req.Context().Done():
					return
				}
			}
			serveGRPCEcho(w, req)
		}),
	}
}

func serveGRPCContinue(ctx context.Context, client *http.Client, continued chan struct{}) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{Got100Continue: func() {
		select {
		case <-continued:
		default:
			close(continued)
		}
	}})
	msg := grpcMessage(9, 'c')
	req, err := http.NewRequestWithContext(ctx, "POST", "https://node1.tail.test:8443/tcp/Continue", bytes.NewReader(msg))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")
	req.Header.Set("Expect", "100-continue")
	resp, err := client.Do(req)
	if err != nil {
		return fail("gRPC 100 Continue: %v", err)
	}
	defer resp.Body.Close()
	if err := serveGRPCReadMessage(resp.Body, msg); err != nil {
		return err
	}
	return serveGRPCTrailers(resp)
}

func serveGRPCFallback(ctx context.Context, client *http.Client) error {
	req, err := http.NewRequestWithContext(ctx, "POST", "https://node1.tail.test:8443/tcp/Fallback", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/grpc-web")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || string(data) != "HTTP/1.1" {
		return fail("ordinary HTTP backend: %s %q %v", resp.Status, data, err)
	}
	return nil
}

func serveGRPCUnix(ctx context.Context, ns string, client *http.Client, backend *http.Server) error {
	req, err := http.NewRequestWithContext(ctx, "POST", "https://node1.tail.test:8443/unix/Unary", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/grpc")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 502 || resp.ProtoMajor != 2 {
		return fail("Unix gRPC without localhost TCP listener: %s %s", resp.Proto, resp.Status)
	}
	for _, addr := range []struct{ network, address string }{{"tcp4", "127.0.0.1:80"}, {"tcp6", "[::1]:80"}} {
		var ln net.Listener
		if err := sys.InNetnsThread(ns, func() error {
			var err error
			ln, err = net.Listen(addr.network, addr.address)
			return err
		}); err != nil {
			return err
		}
		defer ln.Close()
		go func() { _ = backend.Serve(ln) }()
	}
	return serveGRPCUnary(ctx, client, "/unix")
}

func serveGRPCEcho(w http.ResponseWriter, r *http.Request) {
	forwardedHost := "node1.tail.test:8443"
	host := forwardedHost
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr); ok && addr.Port == 80 {
		host = "localhost"
		if !addr.IP.Equal(net.IPv6loopback) {
			http.Error(w, "TCP fallback did not prefer IPv6", http.StatusBadRequest)
			return
		}
	}
	if r.URL.Path == "/Fallback" && r.ProtoMajor == 1 {
		_, _ = io.WriteString(w, r.Proto)
		return
	}
	if r.ProtoMajor != 2 || r.Host != host ||
		r.Header.Get("X-Forwarded-Host") != forwardedHost || r.Header.Get("X-Forwarded-Proto") != "https" ||
		r.Header.Get("Te") != "trailers" {
		http.Error(w, "invalid gRPC proxy request", http.StatusBadRequest)
		return
	}
	if r.URL.Path == "/DeclaredTrailers" {
		_, declared := r.Trailer["Upload-Checksum"]
		if !declared || r.ContentLength != 14 {
			http.Error(w, fmt.Sprintf("upload trailer declaration %v, length %d", r.Trailer, r.ContentLength), 400)
			return
		}
	}
	w.Header().Set("Content-Type", "application/grpc")
	if r.URL.Path == "/TrailersOnly" {
		w.Header().Set("Grpc-Status", "12")
		return
	}
	w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
	for {
		var envelope [5]byte
		_, err := io.ReadFull(r.Body, envelope[:])
		if err == io.EOF {
			w.Header().Set("Grpc-Status", "0")
			w.Header().Set("Grpc-Message", "complete")
			return
		}
		if err != nil || binary.BigEndian.Uint32(envelope[1:]) > 128*1024 {
			return
		}
		if _, err = w.Write(envelope[:]); err != nil {
			return
		}
		if _, err = io.CopyN(w, r.Body, int64(binary.BigEndian.Uint32(envelope[1:]))); err != nil {
			return
		}
		w.(http.Flusher).Flush()
	}
}

func grpcMessage(size int, value byte) []byte {
	message := bytes.Repeat([]byte{value}, 5+size)
	message[0] = 0
	binary.BigEndian.PutUint32(message[1:5], uint32(size))
	return message
}

func serveGRPCRequest(ctx context.Context, client *http.Client, path, contentType string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", "https://node1.tail.test:8443"+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Te", "trailers")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 || resp.Header.Get("Content-Type") != "application/grpc" {
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("gRPC %s: %s %s %q", path, resp.Proto, resp.Status, data)
	}
	return resp, nil
}

func serveGRPCUnary(ctx context.Context, client *http.Client, mount string) error {
	msg := grpcMessage(9, 'u')
	resp, err := serveGRPCRequest(ctx, client, mount+"/Unary", "application/grpc", bytes.NewReader(msg))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil || !bytes.Equal(msg, got) {
		return fail("gRPC unary %s: response %q, %v", mount, got, err)
	}
	if err := serveGRPCTrailers(resp); err != nil {
		return err
	}
	resp, err = serveGRPCRequest(ctx, client, mount+"/TrailersOnly", "application/grpc; charset=utf-8", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if body, err := io.ReadAll(resp.Body); err != nil || len(body) != 0 || resp.Header.Get("Grpc-Status") != "12" {
		return fail("gRPC trailers-only %s: status %q, body %q, %v", mount, resp.Header.Get("Grpc-Status"), body, err)
	}
	return nil
}

func serveGRPCBidi(ctx context.Context, client *http.Client, mount string) error {
	read, write := io.Pipe()
	defer read.Close()
	defer write.Close()
	message := grpcMessage(96*1024, 's')
	first := make(chan error, 1)
	go func() {
		_, err := write.Write(message)
		first <- err
	}()
	resp, err := serveGRPCRequest(ctx, client, mount+"/Bidi", "application/grpc+proto", read)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := serveGRPCReadMessage(resp.Body, message); err != nil {
		return err
	}
	if err := <-first; err != nil {
		return err
	}
	message = grpcMessage(32*1024, 't')
	second := make(chan error, 1)
	go func() {
		_, err := write.Write(message)
		second <- err
	}()
	if err := serveGRPCReadMessage(resp.Body, message); err != nil {
		return err
	}
	if err := <-second; err != nil {
		return err
	}
	write.Close()
	return serveGRPCTrailers(resp)
}

func serveGRPCReadMessage(body io.Reader, want []byte) error {
	got := make([]byte, len(want))
	n, err := io.ReadFull(body, got)
	if err != nil || !bytes.Equal(got, want) {
		return fail("gRPC streaming message: %d bytes read, %v", n, err)
	}
	return nil
}

func serveGRPCTrailers(resp *http.Response) error {
	if n, err := io.Copy(io.Discard, resp.Body); err != nil || n != 0 ||
		resp.Trailer.Get("Grpc-Status") != "0" || resp.Trailer.Get("Grpc-Message") != "complete" {
		return fail("gRPC trailers: %v, %d extra bytes, %v", resp.Trailer, n, err)
	}
	return nil
}

func serveGRPCDeclaredTrailers(ctx context.Context, client *http.Client) error {
	msg := grpcMessage(9, 'd')
	req, err := http.NewRequestWithContext(ctx, "POST", "https://node1.tail.test:8443/tcp/DeclaredTrailers", bytes.NewReader(msg))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")
	req.Trailer = http.Header{"Upload-Checksum": {"complete"}}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return fail("declared upload trailers: %s %q", resp.Status, body)
	}
	if _, ok := resp.Trailer["Grpc-Status"]; !ok {
		return fail("missing response trailer declaration: %v", resp.Trailer)
	}
	if err := serveGRPCReadMessage(resp.Body, msg); err != nil {
		return err
	}
	return serveGRPCTrailers(resp)
}
