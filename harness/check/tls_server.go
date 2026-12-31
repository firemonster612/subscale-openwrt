// A Go TLS 1.3 server that can inject KeyUpdate, fragment handshakes and replay records.

package check

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// Go has no public API to originate KeyUpdate. This transport translates Go's
// outgoing application records to the next traffic secret after injecting one.
// Go itself authenticates and handles the client's KeyUpdate acknowledgement.
type tlsWire struct {
	net.Conn
	log                        bytes.Buffer
	pending                    []byte
	active, update, injected   bool
	fragment                   bool
	handshakeGo, handshakeWire uint64
	goSecret, wireSecret       []byte
	goSeq, wireSeq             uint64
	cipherSuite                uint16
	fault                      tlsFault
}

func tlsExpand(secret []byte, label string, n int) []byte {
	info := []byte{byte(n >> 8), byte(n), byte(6 + len(label))}
	info = append(info, []byte("tls13 "+label)...)
	info = append(info, 0, 1)
	hash := sha256.New
	if len(secret) == 48 {
		hash = sha512.New384
	}
	h := hmac.New(hash, secret)
	h.Write(info)
	return h.Sum(nil)[:n]
}

type tlsRecordOperation bool

const (
	tlsOpen tlsRecordOperation = false
	tlsSeal tlsRecordOperation = true
)

func tlsCrypt(suite uint16, secret []byte, seq uint64, header, body []byte, operation tlsRecordOperation) ([]byte, error) {
	var aead cipher.AEAD
	var err error
	if suite == tls.TLS_CHACHA20_POLY1305_SHA256 {
		aead, err = chacha20poly1305.New(tlsExpand(secret, "key", 32))
	} else {
		n := 16
		if suite == tls.TLS_AES_256_GCM_SHA384 {
			n = 32
		}
		var block cipher.Block
		block, err = aes.NewCipher(tlsExpand(secret, "key", n))
		if err == nil {
			aead, err = cipher.NewGCM(block)
		}
	}
	if err != nil {
		return nil, err
	}
	iv := tlsExpand(secret, "iv", 12)
	for i := 0; i < 8; i++ {
		iv[11-i] ^= byte(seq >> (8 * i))
	}
	if operation == tlsSeal {
		return aead.Seal(nil, iv, body, header), nil
	}
	return aead.Open(nil, iv, body, header)
}
func (w *tlsWire) Write(p []byte) (int, error) {
	if w.active && w.fault != noFault && len(p) > 5 {
		fault := w.fault
		w.fault = noFault
		if fault == faultOversizedRecord {
			_, err := w.Conn.Write([]byte{23, 3, 3, 255, 255})
			return len(p), err
		}
		p = append([]byte(nil), p...)
		p[len(p)-1] ^= 1
		return w.Conn.Write(p)
	}
	// ServerHello is plaintext even when the following records are encrypted.
	if w.cipherSuite == 0 && len(p) >= 44 && p[0] == 22 && p[5] == 2 {
		i := 44 + int(p[43])
		if i+2 <= len(p) {
			w.cipherSuite = uint16(p[i])<<8 | uint16(p[i+1])
		}
	}
	if !w.active && w.fragment {
		return w.fragmentHandshake(p)
	}
	if !w.active || !w.update {
		return w.Conn.Write(p)
	}
	w.pending = append(w.pending, p...)
	for len(w.pending) >= 5 {
		n := int(w.pending[3])<<8 | int(w.pending[4])
		if len(w.pending) < 5+n {
			break
		}
		record := w.pending[:5+n]
		if !w.injected {
			var err error
			if w.goSecret, err = w.secret("SERVER_TRAFFIC_SECRET_0"); err != nil {
				return 0, err
			}
			h := []byte{23, 3, 3, 0, 22}
			body, err := tlsCrypt(w.cipherSuite, w.goSecret, 0, h, []byte{24, 0, 0, 1, 1, 22}, tlsSeal)
			if err != nil {
				return 0, err
			}
			if _, err = w.Conn.Write(append(h, body...)); err != nil {
				return 0, err
			}
			w.wireSecret = tlsExpand(w.goSecret, "traffic upd", len(w.goSecret))
			w.injected = true
		}
		plaintext, err := tlsCrypt(w.cipherSuite, w.goSecret, w.goSeq, record[:5], record[5:], tlsOpen)
		if err != nil {
			return 0, err
		}
		ciphertext, err := tlsCrypt(w.cipherSuite, w.wireSecret, w.wireSeq, record[:5], plaintext, tlsSeal)
		if err != nil {
			return 0, err
		}
		if _, err = w.Conn.Write(append(append([]byte(nil), record[:5]...), ciphertext...)); err != nil {
			return 0, err
		}
		w.goSeq++
		w.wireSeq++
		w.pending = w.pending[5+n:]
	}
	return len(p), nil
}

// secret returns the last secret Go's key log wrote under label.
func (w *tlsWire) secret(label string) ([]byte, error) {
	var secret []byte
	for _, line := range strings.Split(w.log.String(), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == label {
			var err error
			if secret, err = hex.DecodeString(fields[2]); err != nil {
				return nil, err
			}
		}
	}
	if len(secret) != 32 && len(secret) != 48 {
		return nil, fmt.Errorf("missing %s in the key log", label)
	}
	return secret, nil
}

func (w *tlsWire) fragmentHandshake(p []byte) (int, error) {
	w.pending = append(w.pending, p...)
	for len(w.pending) >= 5 {
		n := int(w.pending[3])<<8 | int(w.pending[4])
		if len(w.pending) < 5+n {
			break
		}
		record := w.pending[:5+n]
		if record[0] != 23 {
			if _, err := w.Conn.Write(record); err != nil {
				return 0, err
			}
		} else {
			secret, err := w.secret("SERVER_HANDSHAKE_TRAFFIC_SECRET")
			if err != nil {
				return 0, err
			}
			plain, err := tlsCrypt(w.cipherSuite, secret, w.handshakeGo, record[:5], record[5:], tlsOpen)
			if err != nil {
				return 0, err
			}
			w.handshakeGo++
			if len(plain) == 0 || plain[len(plain)-1] != 22 {
				return 0, fmt.Errorf("expected handshake record")
			}
			plain = plain[:len(plain)-1]
			for len(plain) > 0 {
				n := min(len(plain), 97)
				h := []byte{23, 3, 3, byte((n + 17) >> 8), byte(n + 17)}
				body, err := tlsCrypt(w.cipherSuite, secret, w.handshakeWire, h, append(append([]byte(nil), plain[:n]...), 22), tlsSeal)
				if err != nil {
					return 0, err
				}
				if _, err = w.Conn.Write(append(h, body...)); err != nil {
					return 0, err
				}
				w.handshakeWire++
				plain = plain[n:]
			}
		}
		w.pending = w.pending[5+n:]
	}
	return len(p), nil
}

// tlsServer accepts one connection on a fresh port and serves it as opts
// says. done receives the server's verdict once the connection ends.
func tlsServer(ctx context.Context, fixture tlsFixture, opts tlsServerOpts) (string, <-chan error, func(), error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, nil, err
	}
	done := make(chan error, 1)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(20 * time.Second))
		done <- tlsServe(ctx, raw, fixture, opts)
	}()
	return strconv.Itoa(listener.Addr().(*net.TCPAddr).Port), done, func() { listener.Close() }, nil
}

func tlsServe(ctx context.Context, raw net.Conn, fixture tlsFixture, opts tlsServerOpts) error {
	wire := &tlsWire{Conn: raw, update: opts.keyUpdate, fragment: opts.fragment, fault: opts.fault}
	cfg, err := tlsServerConfig(fixture, opts, &wire.log)
	if err != nil {
		return err
	}
	conn := tls.Server(wire, cfg)
	if err = conn.HandshakeContext(ctx); err != nil {
		return err
	}
	wire.active = true
	state := conn.ConnectionState()
	if state.NegotiatedProtocol != "http/1.1" {
		return fmt.Errorf("ALPN mismatch")
	}
	if opts.doh {
		return tlsDoHReply(conn)
	}
	if opts.aes128 && state.CipherSuite != tls.TLS_AES_128_GCM_SHA256 {
		return fmt.Errorf("expected TLS 1.3 AES-128-GCM")
	}
	if state.ServerName != opts.sni {
		return fmt.Errorf("SNI mismatch: %q", state.ServerName)
	}
	if err = tlsEcho(conn); err != nil {
		return err
	}
	if opts.keyUpdate && !wire.injected {
		return fmt.Errorf("KeyUpdate not injected")
	}
	if err = conn.CloseWrite(); err != nil {
		return err
	}
	b := make([]byte, 1)
	n, err := conn.Read(b)
	if n != 0 || err != io.EOF {
		return fmt.Errorf("close_notify: %d %v", n, err)
	}
	return nil
}

func tlsServerConfig(fixture tlsFixture, opts tlsServerOpts, keyLog io.Writer) (*tls.Config, error) {
	block, _ := pem.Decode(fixture.Key)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	chain, err := tlsServerChain(fixture, opts.chain)
	if err != nil {
		return nil, err
	}
	cert := tls.Certificate{Certificate: chain, PrivateKey: key}
	if opts.pss384 {
		cert.SupportedSignatureAlgorithms = []tls.SignatureScheme{tls.PSSWithSHA384}
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"}, SessionTicketsDisabled: true, KeyLogWriter: keyLog,
		CurvePreferences: []tls.CurveID{tls.X25519}, DynamicRecordSizingDisabled: true}
	if opts.curve != 0 {
		cfg.CurvePreferences = []tls.CurveID{opts.curve}
	}
	if opts.tls12 {
		cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		cfg.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
	}
	return cfg, nil
}

func tlsServerChain(fixture tlsFixture, chain tlsChain) ([][]byte, error) {
	switch chain {
	case chainLeaf:
		return fixture.DER[:1], nil
	case chainMeta, chainLeafMeta:
		meta, err := tlsMetaCert()
		if err != nil {
			return nil, err
		}
		certs := fixture.DER[:2]
		if chain == chainLeafMeta {
			certs = fixture.DER[:1]
		}
		return append(append([][]byte(nil), certs...), meta), nil
	}
	return fixture.DER[:len(fixture.DER)-1], nil
}

// tlsEcho echoes the client's patterned 1 + 16 KiB + 100 KiB payload.
func tlsEcho(conn *tls.Conn) error {
	const total = 1 + 16384 + 100*1024
	b := make([]byte, 16384)
	for seen := 0; seen < total; {
		need := min(len(b), total-seen)
		if seen == 0 {
			need = 1
		}
		n, err := io.ReadFull(conn, b[:need])
		if err != nil {
			return err
		}
		for i, v := range b[:n] {
			if v != byte((seen+i)*17+3) {
				return fmt.Errorf("bad client payload at %d", seen+i)
			}
		}
		seen += n
		if _, err = conn.Write(b[:n]); err != nil {
			return err
		}
	}
	return nil
}

func tlsDoHReply(conn *tls.Conn) error {
	req, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		return err
	}
	defer req.Body.Close()
	if req.Method != "POST" || req.URL.Path != "/dns-query" || req.ContentLength != 12 {
		return fmt.Errorf("unexpected DoH request: %s %s length %d", req.Method, req.URL, req.ContentLength)
	}
	var wire [12]byte
	if _, err := io.ReadFull(req.Body, wire[:]); err != nil {
		return err
	}
	wire[2] |= 0x80
	_, err = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 12\r\n\r\n%s", wire[:])
	return err
}
