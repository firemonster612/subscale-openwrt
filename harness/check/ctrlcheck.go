// Control transport interoperability and reproducible upstream Noise transcripts.

package check

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"time"

	"tailscale.com/control/controlbase"
	"tailscale.com/control/controlhttp/controlhttpserver"
	"tailscale.com/tailcfg"

	"subscale/harness/sys"
)

type captureConn struct {
	net.Conn
	wire bytes.Buffer
}

func (c *captureConn) Write(b []byte) (int, error) {
	c.wire.Write(b)
	return c.Conn.Write(b)
}

type keyResponseFraming bool

const (
	keyContentLength keyResponseFraming = false
	keyChunked       keyResponseFraming = true
)

func ctrlcheck(ctx context.Context) error {
	for _, framing := range []keyResponseFraming{keyContentLength, keyChunked} {
		if err := runControlCheck(ctx, framing); err != nil {
			return fmt.Errorf("ctrlcheck chunked=%v: %w", framing, err)
		}
	}
	fmt.Println("PASS: control key, upgrade, machine identity, early bytes and 0/1/1000/4077/4078-byte echoes")
	return nil
}

func runControlCheck(ctx context.Context, framing keyResponseFraming) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	serverKey, machine := fixedMachineKey(33), fixedMachineKey(1)
	done := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/key", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RawQuery != "v="+strconv.Itoa(int(tailcfg.CurrentCapabilityVersion)) {
			http.Error(w, "incorrect key request", 400)
			return
		}
		b, _ := json.Marshal(tailcfg.OverTLSPublicKeyResponse{PublicKey: serverKey.Public()})
		w.Header().Set("Content-Type", "application/json")
		if framing == keyContentLength {
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
			w.Write(b)
			return
		}
		for _, c := range b {
			w.Write([]byte{c})
			w.(http.Flusher).Flush()
		}
	})
	mux.HandleFunc("/ts2021", func(w http.ResponseWriter, r *http.Request) {
		err := func() error {
			if r.Method != "POST" {
				http.Error(w, "incorrect upgrade method", 400)
				return fmt.Errorf("upgrade method %q", r.Method)
			}
			c, err := controlhttpserver.AcceptHTTP(ctx, w, r, serverKey, func(version int, w io.Writer) error {
				if version != int(tailcfg.CurrentCapabilityVersion) {
					return fmt.Errorf("protocol version %d", version)
				}
				_, err := w.Write([]byte{'\xff', '\xff', '\xff', 'T', 'S', 0, 0, 0, 2, '{', '}'})
				return err
			})
			if err != nil {
				return err
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			if c.Peer() != machine.Public() {
				return fmt.Errorf("client machine key %s", c.Peer())
			}
			for _, n := range []int{0, 1, 1000, 4077, 4078} {
				b := make([]byte, n)
				if _, err := io.ReadFull(c, b); err != nil {
					return fmt.Errorf("read %d bytes: %w", n, err)
				}
				for i, v := range b {
					if v != byte(i*31+n) {
						return fmt.Errorf("size %d byte %d: %02x", n, i, v)
					}
				}
				if _, err := c.Write(b); err != nil {
					return err
				}
			}
			return nil
		}()
		done <- err
	})
	s := httptest.NewServer(mux)
	defer s.Close()
	_, port, err := net.SplitHostPort(s.Listener.Addr().String())
	if err != nil {
		return err
	}
	//lint:ignore SA1019 The C control probe consumes exactly 32 raw private-key bytes, without a typed text prefix.
	priv := hex.EncodeToString(machine.UntypedBytes())
	cmd := exec.CommandContext(ctx, sys.NativeBinary("ctrlcheck"), port, priv,
		strconv.Itoa(int(tailcfg.CurrentCapabilityVersion)))
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return err
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func genTS2021Vector(ctx context.Context) error {
	// key.NewMachine reads crypto/rand.Reader, so upstream needs no patch.
	entropy := make([]byte, 64)
	for i := range entropy {
		entropy[i] = byte(65 + i)
	}
	old := crand.Reader
	crand.Reader = bytes.NewReader(entropy)
	defer func() { crand.Reader = old }()
	machine, server := fixedMachineKey(1), fixedMachineKey(33)
	init, cont, err := controlbase.ClientDeferred(machine, server.Public(), 148)
	if err != nil {
		return err
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	clientWire, serverWire := &captureConn{Conn: a}, &captureConn{Conn: b}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	type result struct {
		c   *controlbase.Conn
		err error
	}
	done := make(chan result, 1)
	go func() {
		c, err := controlbase.Server(ctx, serverWire, server, init)
		done <- result{c, err}
	}()
	c, err := cont(ctx, clientWire)
	if err != nil {
		return err
	}
	s := <-done
	if s.err != nil {
		return s.err
	}
	fmt.Printf("init=%x\nresponse=%x\n", init, serverWire.wire.Bytes())
	serverWire.wire.Reset()
	for _, pair := range []struct {
		name     string
		from, to *controlbase.Conn
		wire     *captureConn
	}{
		{"client", c, s.c, clientWire},
		{"server", s.c, c, serverWire},
	} {
		for i := 0; i < 2; i++ {
			msg := []byte(pair.name)
			errch := make(chan error, 1)
			go func() { _, err := pair.from.Write(msg); errch <- err }()
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(pair.to, got); err != nil {
				return err
			}
			if err := <-errch; err != nil {
				return err
			}
			if !bytes.Equal(got, msg) {
				return fmt.Errorf("vector plaintext mismatch")
			}
			fmt.Printf("%s%d=%x\n", pair.name, i, pair.wire.wire.Bytes())
			pair.wire.wire.Reset()
		}
	}
	return nil
}

func init() {
	registerModes("ctrlcheck", modes{"": ctrlcheck})
	registerModes("gen-ts2021-vector", modes{"": genTS2021Vector})
}
