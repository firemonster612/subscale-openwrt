// Check the C stream chain against the pinned DERP server and Go DERP client.

package check

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/netmon"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"

	"subscale/harness/sys"
)

func init() { registerModes("derpcheck", modes{"": derpcheck}) }

func derpcheck(ctx context.Context) error {
	fixtures, err := loadTLSFixtures()
	if err != nil {
		return err
	}
	dir, err := sys.ResultDir()
	if err != nil {
		return err
	}
	for _, mode := range derpModes {
		if err = derpCheckCase(ctx, dir, mode, fixtures[0]); err != nil {
			return fmt.Errorf("DERP %s: %w", mode.name, err)
		}
	}
	return nil
}

// derpCase is one DERP mode's server, Go client and C client.
type derpCase struct {
	server    *derpserver.Server
	serverKey key.NodePrivate
	events    chan derpObserved
	requests  chan *http.Request
	http      *httptest.Server
	goKey     key.NodePrivate
	gc        *derphttp.Client
	cKey      key.NodePublic // the C client whose connection tap observes
	tap       *derpTestConn
	p         *probe
}

func derpCheckCase(ctx context.Context, dir string, mode derpMode, fixture tlsFixture) (result error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	c := &derpCase{serverKey: key.NewNode(), events: make(chan derpObserved, 64), requests: make(chan *http.Request, 8)}
	c.server = derpserver.New(c.serverKey, logger.Discard)
	defer c.server.Close()
	if err := c.serve(mode, fixture); err != nil {
		return err
	}
	defer c.http.Close()
	defer c.http.CloseClientConnections()
	if err := c.connectGo(ctx, mode, fixture); err != nil {
		return err
	}
	defer c.gc.Close()
	referenceRequest := <-c.requests
	if err := c.startC(ctx, dir, mode, fixture); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, c.p.stop()) }()
	for _, phase := range []func(context.Context) error{
		func(ctx context.Context) error { return c.checkHandshakes(ctx, referenceRequest) },
		c.checkPackets, c.checkBackpressure, c.checkPingPreferred, c.checkServerInfoLimit, c.checkFrames, c.checkClose,
	} {
		if err := phase(ctx); err != nil {
			return err
		}
	}
	const summary = "derpcheck %s PASS: four clients, ClientInfo/HTTP parity, packets 0/1/1280/1923 + 100 ordered each way, oversized packet drop, streamed 1 MiB ServerInfo, backpressure (pong dropped, NotePreferred deferred), ping/pong, preferred, peer gone, health, restart, close\n"
	fmt.Printf(summary, mode.name)
	return nil
}

// serve starts the DERP server as mode says, tapping every client connection.
func (c *derpCase) serve(mode derpMode, fixture tlsFixture) error {
	h := derpserver.Handler(c.server)
	c.http = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.requests <- r.Clone(context.Background())
		h.ServeHTTP(derpHijacker{w, c.events}, r)
	}))
	if mode.ipv6 {
		ln, err := net.Listen("tcp6", "[::1]:0")
		c.http.Listener.Close()
		if err != nil {
			return err
		}
		c.http.Listener = ln
	}
	if mode.cert == derpNoTLS {
		c.http.Start()
		return nil
	}
	cert, err := mode.certificate(fixture, c.server.MetaCert())
	if err != nil {
		return err
	}
	c.http.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	c.http.StartTLS()
	return nil
}

// connectGo connects Go's DERP client, which trusts the fixture's root and,
// when no chain leads there, the served leaf.
func (c *derpCase) connectGo(ctx context.Context, mode derpMode, fixture tlsFixture) error {
	c.goKey = key.NewNode()
	gc, err := derphttp.NewClient(c.goKey, c.http.URL+"/derp", logger.Discard, netmon.NewStatic())
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.DER[2]}))
	if mode.cert.servesBareLeaf() {
		pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.http.TLS.Certificates[0].Certificate[0]}))
	}
	gc.TLSConfig = &tls.Config{RootCAs: pool}
	go func() {
		<-ctx.Done()
		gc.Close()
	}()
	c.gc = gc
	if err = gc.Connect(ctx); err != nil {
		return err
	}
	_, err = derpObserve(ctx, c.events, derp.FrameClientInfo)
	return err
}

// startC starts the C client, which opens four connections as four identities.
func (c *derpCase) startC(ctx context.Context, dir string, mode derpMode, fixture tlsFixture) error {
	root := filepath.Join(dir, "derp-roots.pem")
	if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.DER[2]}), 0600); err != nil {
		return err
	}
	port := strconv.Itoa(c.http.Listener.Addr().(*net.TCPAddr).Port)
	cmd := exec.CommandContext(ctx, sys.NativeBinary("derpcheck"), port, root, mode.certname(fixture), mode.name, c.goKey.Public().UntypedHexString())
	var err error
	c.p, err = startProbe(ctx, probeSpec{name: "c DERP client", cmd: cmd, quit: "q", memory: memoryReported})
	return err
}

// derpMode is how the DERP server serves the C client, and how the client verifies it.
type derpMode struct {
	name string // also test/magic/derpcheck.c's mode argument
	ipv6 bool   // listen on [::1]
	cert derpCert
}

// derpCert is the certificate chain the DERP server sends.
type derpCert int

const (
	derpChain      derpCert = iota // leaf and intermediate
	derpNoTLS                      // plain HTTP
	derpSelfSigned                 // the leaf, self-signed
	derpChainMeta                  // leaf, intermediate and derper's meta certificate
	derpLeafMeta                   // leaf and derper's meta certificate
)

var derpModes = []derpMode{
	{name: "insecure", cert: derpSelfSigned},
	{name: "certname", cert: derpChainMeta},
	{name: "pin", cert: derpLeafMeta},
	{name: "dns", cert: derpChain},
	{name: "ipv6", ipv6: true, cert: derpChain},
	{name: "plain", cert: derpNoTLS},
}

// servesBareLeaf reports whether no chain leads from the served leaf to the
// fixture's root, so a Go client must trust the leaf itself.
func (c derpCert) servesBareLeaf() bool { return c == derpSelfSigned || c == derpLeafMeta }

// certificate is the server's certificate for fixture; meta is derper's meta certificate.
func (m derpMode) certificate(fixture tlsFixture, meta []byte) (tls.Certificate, error) {
	cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.DER[0]}), fixture.Key)
	if err != nil {
		return cert, err
	}
	switch m.cert {
	case derpChain:
		cert.Certificate = fixture.DER[:2]
	case derpSelfSigned:
		leaf, err := x509.ParseCertificate(fixture.DER[0])
		if err != nil {
			return cert, err
		}
		selfSigned, err := x509.CreateCertificate(rand.Reader, leaf, leaf, cert.PrivateKey.(crypto.Signer).Public(), cert.PrivateKey)
		cert.Certificate = [][]byte{selfSigned}
		return cert, err
	// derper's meta certificate lets clients skip the upgrade's round trip
	// (Derp-Fast-Start); the other TLS modes keep the 101 exchange.
	case derpChainMeta:
		cert.Certificate = [][]byte{fixture.DER[0], fixture.DER[1], meta}
	case derpLeafMeta:
		cert.Certificate = [][]byte{fixture.DER[0], meta}
	}
	return cert, nil
}

// certname is the name the C client verifies the server's certificate against:
// none, a name, or a pin of the leaf.
func (m derpMode) certname(fixture tlsFixture) string {
	switch m.cert {
	case derpNoTLS, derpSelfSigned:
		return ""
	case derpLeafMeta:
		hash := sha256.Sum256(fixture.DER[0])
		return "sha256-raw:" + hex.EncodeToString(hash[:])
	}
	return "localhost"
}
