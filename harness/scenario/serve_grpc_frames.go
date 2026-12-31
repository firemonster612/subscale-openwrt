// Exercise stream cancellation and retries with explicit HTTP/2 frames.

package scenario

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"subscale/harness/sys"
)

func serveGRPCRejectUpload(w http.ResponseWriter, req *http.Request) {
	w.WriteHeader(http.StatusRequestEntityTooLarge)
	_, _ = io.WriteString(w, "reject ")
	w.(http.Flusher).Flush()
	if err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		return
	}
	var data [1]byte
	if n, _ := req.Body.Read(data[:]); n != 0 {
		_, _ = io.WriteString(w, "received upload")
		return
	}
	_, _ = io.WriteString(w, "complete")
}

func serveGRPCEarlyRejection(ctx context.Context, tr *http.Transport) error {
	conn, err := tr.DialContext(ctx, "tcp", "node1.tail.test:8443")
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	cfg := tr.TLSClientConfig.Clone()
	cfg.ServerName = "node1.tail.test"
	cfg.NextProtos = []string{"h2"}
	wire := tls.Client(conn, cfg)
	if _, err := io.WriteString(wire, http2.ClientPreface); err != nil {
		return err
	}
	fr := http2.NewFramer(wire, wire)
	if err := fr.WriteSettings(); err != nil {
		return err
	}
	var head bytes.Buffer
	enc := hpack.NewEncoder(&head)
	for _, h := range []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "node1.tail.test:8443"},
		{Name: ":path", Value: "/tcp/Reject"},
		{Name: "content-type", Value: "application/grpc"},
	} {
		if err := enc.WriteField(h); err != nil {
			return err
		}
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: head.Bytes(), EndHeaders: true}); err != nil {
		return err
	}
	var body bytes.Buffer
	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			return fail("early rejection: %v", err)
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				if err := fr.WriteSettingsAck(); err != nil {
					return err
				}
			}
		case *http2.DataFrame:
			body.Write(f.Data())
			if body.String() == "reject " && !f.StreamEnded() {
				if err := fr.WriteData(1, false, []byte("upload")); err != nil {
					return err
				}
			}
			if f.StreamEnded() {
				if body.String() != "reject complete" {
					return fail("early rejection body: %q", body.String())
				}
				return nil
			}
		case *http2.RSTStreamFrame:
			return fail("early rejection reset before response ended: %v", f.ErrCode)
		}
	}
}

func serveGRPCRetryBackend(ns string) (net.Listener, error) {
	var listener net.Listener
	if err := sys.InNetnsThread(ns, func() error {
		var err error
		listener, err = net.Listen("tcp4", "127.0.0.1:0")
		return err
	}); err != nil {
		return nil, err
	}
	var refused, goAway atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveGRPCRetryConnection(conn, &refused, &goAway)
		}
	}()
	return listener, nil
}

func serveGRPCRetryConnection(conn net.Conn, refused, goAway *atomic.Int32) {
	defer conn.Close()
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(conn, preface); err != nil || string(preface) != http2.ClientPreface {
		return
	}
	fr := http2.NewFramer(conn, conn)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if fr.WriteSettings() != nil {
		return
	}
	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() && fr.WriteSettingsAck() != nil {
				return
			}
		case *http2.MetaHeadersFrame:
			if serveGRPCRetryFrame(fr, f, refused, goAway) != nil {
				return
			}
		}
	}
}

func serveGRPCRetryFrame(fr *http2.Framer, f *http2.MetaHeadersFrame, refused, goAway *atomic.Int32) error {
	switch f.PseudoValue("path") {
	case "/Refused":
		if refused.Add(1) <= 2 {
			return fr.WriteRSTStream(f.StreamID, http2.ErrCodeRefusedStream)
		}
	case "/GoAway":
		if goAway.Add(1) == 1 {
			return fr.WriteGoAway(max(f.StreamID, 2)-2, http2.ErrCodeNo, nil)
		}
	}
	var head bytes.Buffer
	enc := hpack.NewEncoder(&head)
	_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
	_ = enc.WriteField(hpack.HeaderField{Name: "content-type", Value: "application/grpc"})
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, BlockFragment: head.Bytes(), EndHeaders: true}); err != nil {
		return err
	}
	return fr.WriteData(f.StreamID, true, []byte("retried"))
}

func serveGRPCRetries(ctx context.Context, client *http.Client) error {
	for _, path := range []string{"/retry/Refused", "/retry/GoAway"} {
		resp, err := serveGRPCRequest(ctx, client, path, "application/grpc", nil)
		if err != nil {
			return err
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(data) != "retried" {
			return fail("gRPC retry %s: %q, %v", path, data, err)
		}
	}
	return nil
}
