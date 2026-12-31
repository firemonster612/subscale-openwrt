// Exercise the C HTTP/2 client against the Go server and compare Go's client.

package check

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"subscale/harness/diff"
	"subscale/harness/sys"
)

var h2Paths = []string{"/stream", "/small", "/big", "/echo", "/trailers", "/ping", "/badlength", "/overlong", "/goaway"}

// Splitting HEADERS below the server's normal frame size exercises CONTINUATION
// without making large headers a prerequisite. No HPACK bytes are changed.
type splitH2Conn struct {
	net.Conn
	pending []byte
}

func (c *splitH2Conn) Write(p []byte) (int, error) {
	c.pending = append(c.pending, p...)
	for len(c.pending) >= 9 {
		h := c.pending
		n := int(h[0])<<16 | int(h[1])<<8 | int(h[2])
		if len(h) < 9+n {
			break
		}
		f := append([]byte(nil), h[:9+n]...)
		// Go's server forbids overlong writes, so corrupt this test body on the wire.
		if f[3] == 0 && string(f[9:]) == "{}!" {
			f = append(f, '!')
			f[2]++
		}
		c.pending = c.pending[9+n:]
		if f[3] == 1 && f[4]&4 != 0 && n > 1 {
			flags := f[4]
			first := append([]byte(nil), f[:10]...)
			first[0], first[1], first[2], first[4] = 0, 0, 1, flags&^4
			rest := append([]byte(nil), f[:9]...)
			n--
			rest[0], rest[1], rest[2], rest[3], rest[4] = byte(n>>16), byte(n>>8), byte(n), 9, 4
			rest = append(rest, f[10:]...)
			if _, err := c.Conn.Write(first); err != nil {
				return 0, err
			}
			if _, err := c.Conn.Write(rest); err != nil {
				return 0, err
			}
		} else if _, err := c.Conn.Write(f); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

type splitH2Listener struct{ net.Listener }

func (l splitH2Listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &splitH2Conn{Conn: c}, nil
}

func h2Server() (string, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{Protocols: protocols, HTTP2: &http.HTTP2Config{
		SendPingTimeout: 10 * time.Millisecond, PingTimeout: time.Second,
	}}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/octet-stream")
		w.Header().Set("date", "Sat, 14 Nov 2026 12:00:00 GMT")
		switch r.URL.Path {
		case "/badlength", "/overlong":
			w.Header().Set("content-length", "3")
			if r.URL.Path == "/overlong" {
				io.WriteString(w, "{}!")
			} else {
				io.WriteString(w, "{}")
			}
		case "/small":
			io.WriteString(w, "small response\n")
		case "/big":
			b := make([]byte, 8192)
			for i := range b {
				b[i] = byte(i*13 + 7)
			}
			w.Header().Set("content-length", strconv.Itoa(2<<20))
			for i := 0; i < (2<<20)/len(b); i++ {
				if _, err := w.Write(b); err != nil {
					return
				}
			}
		case "/echo":
			b, err := io.ReadAll(r.Body)
			if err != nil {
				return
			}
			w.Write(b)
		case "/stream":
			for i := 0; i < 20; i++ {
				fmt.Fprintf(w, "chunk %02d\n", i)
				w.(http.Flusher).Flush()
				// Pace stream chunks against the monotonic clock.
				time.Sleep(50 * time.Millisecond)
			}
		case "/trailers":
			w.Header().Set("Trailer", "x-check")
			io.WriteString(w, "trailer body")
			w.Header().Set("x-check", "complete")
		case "/ping":
			io.WriteString(w, "before ping\n")
			w.(http.Flusher).Flush()
			// Give the peer 100 ms on the monotonic clock to send a PING.
			time.Sleep(100 * time.Millisecond)
			io.WriteString(w, "after ping\n")
		case "/goaway":
			// Go translates this handler hint into GOAWAY and strips the field.
			w.Header().Set("Connection", "close")
			io.WriteString(w, "goodbye\n")
			w.(http.Flusher).Flush()
			// Hold the GOAWAY response open briefly on the monotonic clock after flushing.
			time.Sleep(50 * time.Millisecond)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	srv.Handler = handler
	go srv.Serve(splitH2Listener{ln})
	return ln.Addr().String(), func() { srv.Close(); ln.Close() }, nil
}

func h2Reference(ctx context.Context, addr string) (string, error) {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	tr := &http.Transport{Protocols: protocols}
	defer tr.CloseIdleConnections()
	var out strings.Builder
	for _, path := range h2Paths {
		var body io.Reader
		method := "GET"
		if path == "/echo" {
			b := make([]byte, 30000)
			for i := range b {
				b[i] = byte(i*17 + 3)
			}
			body, method = bytes.NewReader(b), "POST"
		}
		req, err := http.NewRequestWithContext(ctx, method, "http://"+addr+path, body)
		if err != nil {
			return "", err
		}
		req.Header.Set("content-type", "application/octet-stream")
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return "", err
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if path == "/badlength" || path == "/overlong" {
			if err == nil {
				return "", fmt.Errorf("%s: expected body length error", path)
			}
			fmt.Fprintf(&out, "%s stream error\n", path)
			continue
		}
		if err != nil {
			return "", err
		}
		var sum uint32
		for _, v := range b {
			sum += uint32(v)
		}
		count := 1 // :status is not retained in net/http.Header.
		for _, values := range resp.Header {
			count += len(values)
		}
		for _, values := range resp.Trailer {
			count += len(values)
		}
		// Go exposes the Trailer declaration as resp.Trailer keys only.
		if len(resp.Trailer) > 0 {
			count++
		}
		fmt.Fprintf(&out, "%s %d %d %d %d\n", path, resp.StatusCode, count, len(b), sum)
	}
	return out.String(), nil
}

func h2check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	addr, closeRef, err := h2Server()
	if err != nil {
		return err
	}
	want, err := h2Reference(ctx, addr)
	closeRef()
	if err != nil {
		return fmt.Errorf("go HTTP/2 baseline: %w", err)
	}
	addr, closeC, err := h2Server()
	if err != nil {
		return err
	}
	defer closeC()
	_, port, _ := net.SplitHostPort(addr)
	cmd := exec.CommandContext(ctx, sys.NativeBinary("h2check"), port)
	cmd.Stderr = os.Stderr
	got, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("c h2check: %w\n%s", err, got)
	}
	if string(got) != want {
		diff.Print(want, string(got))
		return fmt.Errorf("HTTP/2 summaries differ")
	}
	fmt.Print(string(got))
	fmt.Println("h2check PASS: Go/C summaries identical; concurrent streams, flow control, CONTINUATION, PING, trailers, GOAWAY")
	return nil
}

func init() { registerModes("h2check", modes{"": h2check}) }
