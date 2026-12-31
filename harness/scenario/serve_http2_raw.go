// Speak raw HTTP/2 frames to Serve: a refused TLS 1.2 cipher suite, and sessions whose
// responses the client holds back with a zero window.

package scenario

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	"subscale/harness/sys"
)

const (
	h2Data          = 0
	h2Headers       = 1
	h2Settings      = 4
	h2Goaway        = 7
	h2EndStream     = 1
	h2EndHeaders    = 4
	h2InitialWindow = 4
)

func dialServeH2Raw(ctx context.Context, ns, ip string, ca []byte, cfg *tls.Config) (*tls.Conn, error) {
	certs := x509.NewCertPool()
	certs.AppendCertsFromPEM(ca)
	cfg.RootCAs = certs
	cfg.ServerName = "node1.tail.test"
	cfg.NextProtos = []string{"h2"}
	var conn net.Conn
	err := sys.InNetnsThread(ns, func() (err error) {
		conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(ip, "8443"))
		return err
	})
	if err != nil {
		return nil, err
	}
	tc := tls.Client(conn, cfg)
	_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.HandshakeContext(ctx); err != nil || tc.ConnectionState().NegotiatedProtocol != "h2" {
		tc.Close()
		return nil, fail("HTTP/2 raw handshake: %q %v", tc.ConnectionState().NegotiatedProtocol, err)
	}
	return tc, nil
}

func h2Frame(kind, flags byte, stream uint32, payload []byte) []byte {
	f := []byte{byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload)), kind, flags, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(f[5:], stream)
	return append(f, payload...)
}

func readH2Frame(r io.Reader) (kind byte, stream uint32, payload []byte, err error) {
	var h [9]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return
	}
	payload = make([]byte, int(h[0])<<16|int(h[1])<<8|int(h[2]))
	_, err = io.ReadFull(r, payload)
	return h[3], binary.BigEndian.Uint32(h[5:]) &^ (1 << 31), payload, err
}

// probeServeH2Cipher negotiates h2 over TLS 1.2 with only CBC suites, which RFC 9113
// prohibits; Go's server answers with a GOAWAY before its SETTINGS.
func probeServeH2Cipher(ctx context.Context, r scenarioRun, ip string, ca []byte) error {
	tc, err := dialServeH2Raw(ctx, r.nodes[0].netns(), ip, ca, &tls.Config{
		MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
	})
	if err != nil {
		return err
	}
	defer tc.Close()
	kind, _, payload, err := readH2Frame(tc)
	if err != nil || kind != h2Goaway || len(payload) < 8 {
		return fail("HTTP/2 prohibited cipher: frame %d %x: %v", kind, payload, err)
	}
	r.record("serve.h2.cipher", fmt.Sprintf("GOAWAY last=%d code=%d debug=%q",
		binary.BigEndian.Uint32(payload), binary.BigEndian.Uint32(payload[4:]), payload[8:]))
	return nil
}

// holdServeH2 opens sessions that each send an upload before acknowledging Serve's SETTINGS
// and downloads they never take: a zero window leaves every response waiting in Serve.
func holdServeH2(ctx context.Context, ns, ip string, ca []byte, sessions, downloads int) (func(), error) {
	var held []*tls.Conn
	stop := func() {
		for _, c := range held {
			c.Close()
		}
	}
	for range sessions {
		tc, err := dialServeH2Raw(ctx, ns, ip, ca, &tls.Config{})
		if err != nil {
			stop()
			return nil, err
		}
		held = append(held, tc)
		if err := holdServeH2Session(tc, downloads); err != nil {
			stop()
			return nil, err
		}
	}
	return stop, nil
}

func holdServeH2Session(tc *tls.Conn, downloads int) error {
	var out bytes.Buffer
	out.WriteString("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	out.Write(h2Frame(h2Settings, 0, 0, []byte{0, h2InitialWindow, 0, 0, 0, 0}))
	block := func(method byte) []byte {
		b := []byte{method, 0x87, 0x04, 4, '/', 'h', '2', '/', 0x01, 17}
		return append(b, "unrelated.invalid"...)
	}
	out.Write(h2Frame(h2Headers, h2EndHeaders, 1, block(0x83)))
	upload := make([]byte, 15000)
	for i := range 4 {
		flags := byte(0)
		if i == 3 {
			flags = h2EndStream
		}
		out.Write(h2Frame(h2Data, flags, 1, upload))
	}
	for i := range downloads {
		out.Write(h2Frame(h2Headers, h2EndHeaders|h2EndStream, uint32(3+2*i), block(0x82)))
	}
	if _, err := tc.Write(out.Bytes()); err != nil {
		return err
	}
	for waiting := downloads + 1; waiting > 0; {
		kind, stream, _, err := readH2Frame(tc)
		if err != nil {
			return fail("HTTP/2 held session: %v", err)
		}
		if kind == h2Headers && stream != 0 {
			waiting--
		}
	}
	return nil
}
