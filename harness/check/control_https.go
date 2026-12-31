// HTTPS control discovery and upgrade, compared with the reference daemon per server mode.

package check

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"

	"subscale/harness/sys"
)

// httpsMode is how the HTTPS control server behaves.
type httpsMode struct {
	name string
	// explicitPort serves HTTP/1.1 TLS on an ephemeral port the URL names.
	// Otherwise the server listens on 443, with HTTP/2, and the URL names no port.
	explicitPort bool
	plainHTTP    bool // also serve the same handler as plain HTTP on port 80
	stallPlain   bool // plain HTTP requests never get an answer
	refuseNoALPN bool // a ClientHello without ALPN gets an untrusted certificate
	untrusted    bool // the client trusts another root and must send nothing
}

var httpsModes = []httpsMode{
	{name: "plain", plainHTTP: true},
	{name: "refused", refuseNoALPN: true},
	{name: "stalled", plainHTTP: true, stallPlain: true},
	{name: "explicit", explicitPort: true},
	{name: "port80", explicitPort: true, plainHTTP: true},
	{name: "untrusted", untrusted: true},
}

// httpsRequest and httpsHello are the externally visible discovery and upgrade
// fields. Noise's fresh ephemeral keys are ignored, and registration and map
// bodies are compared separately.
type httpsRequest struct {
	Method, URI, Host, Proto string
	TLS                      bool
}
type httpsHello struct {
	Name string
	ALPN []string
}

// httpsSeen is what reached the HTTPS control server and when.
type httpsSeen struct {
	requests              []httpsRequest
	hellos                []httpsHello
	keyAt, plainAt, tlsAt time.Time
}

// httpsTransport records what reaches the HTTPS control server.
type httpsTransport struct {
	mu   sync.Mutex
	seen httpsSeen
}

func (t *httpsTransport) request(r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seen.requests = append(t.seen.requests, httpsRequest{r.Method, r.URL.RequestURI(), r.Host, r.Proto, r.TLS != nil})
	if r.URL.Path == "/key" {
		t.seen.keyAt = time.Now()
	}
	if r.URL.Path == "/ts2021" {
		if r.TLS != nil {
			t.seen.tlsAt = time.Now()
		} else {
			t.seen.plainAt = time.Now()
		}
	}
}

func (t *httpsTransport) hello(ch *tls.ClientHelloInfo) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seen.hellos = append(t.seen.hellos, httpsHello{ch.ServerName, slices.Clone(ch.SupportedProtos)})
}

// reset returns what was recorded and starts a new recording.
func (t *httpsTransport) reset() httpsSeen {
	t.mu.Lock()
	defer t.mu.Unlock()
	seen := t.seen
	t.seen = httpsSeen{}
	return seen
}

// httpsControl is testcontrol served as one HTTPS mode says.
type httpsControl struct {
	mode      httpsMode
	tc        *testcontrol.Server
	capture   *controlCapture
	transport httpsTransport
	roots     string // the root file the reference daemon and C client trust
	closers   []func()
}

func (s *httpsControl) close() {
	for _, c := range slices.Backward(s.closers) {
		c()
	}
}

// HTTPS discovery is authenticated; the outer upgrade TLS, like Go's, is not.
func checkHTTPSControl(ctx context.Context, dir string, derpMap *tailcfg.DERPMap, mode httpsMode) error {
	s, err := startHTTPSControl(dir, derpMap, mode)
	if err != nil {
		return err
	}
	defer s.close()
	if mode.untrusted {
		return s.checkUntrusted(ctx, dir)
	}
	return s.checkParity(ctx, dir)
}

func startHTTPSControl(dir string, derpMap *tailcfg.DERPMap, mode httpsMode) (*httpsControl, error) {
	fixtures, err := loadTLSFixtures()
	if err != nil {
		return nil, err
	}
	trusted, err := tlsFixtureCert(fixtures[0])
	if err != nil {
		return nil, err
	}
	other, err := tlsFixtureCert(fixtures[1])
	if err != nil {
		return nil, err
	}
	root := fixtures[0].DER[2]
	if mode.untrusted {
		root = fixtures[1].DER[2]
	}
	s := &httpsControl{mode: mode, capture: newControlCapture(), roots: filepath.Join(dir, "control-roots.pem")}
	if err := os.WriteFile(s.roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}), 0600); err != nil {
		return nil, err
	}
	s.tc = &testcontrol.Server{Logf: logger.Discard, DERPMap: derpMap, MaybeRejectRequest: s.capture.intercept}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.transport.request(r)
		if mode.stallPlain && r.TLS == nil {
			<-r.Context().Done()
			return
		}
		s.tc.ServeHTTP(w, r)
	})
	addr := "127.0.0.1:443"
	if mode.explicitPort {
		addr = "127.0.0.1:0"
	}
	server, err := serveControl(addr, handler, func(server *httptest.Server) {
		server.EnableHTTP2 = !mode.explicitPort
		server.TLS = &tls.Config{Certificates: []tls.Certificate{trusted}, MinVersion: tls.VersionTLS13,
			GetConfigForClient: func(ch *tls.ClientHelloInfo) (*tls.Config, error) {
				s.transport.hello(ch)
				if mode.refuseNoALPN && len(ch.SupportedProtos) == 0 {
					return &tls.Config{Certificates: []tls.Certificate{other}, MinVersion: tls.VersionTLS13}, nil
				}
				return nil, nil
			}}
		server.StartTLS()
	})
	if err != nil {
		return nil, err
	}
	s.closers = append(s.closers, server.close)
	s.tc.ExplicitBaseURL = "https://localhost"
	if mode.explicitPort {
		s.tc.ExplicitBaseURL += fmt.Sprintf(":%d", server.port())
	}
	if mode.plainHTTP {
		plain, err := serveControl("127.0.0.1:80", handler, (*httptest.Server).Start)
		if err != nil {
			s.close()
			return nil, err
		}
		s.closers = append(s.closers, plain.close)
	}
	return s, nil
}

// tlsFixtureCert is fixture's leaf and intermediate with its key.
func tlsFixtureCert(f tlsFixture) (tls.Certificate, error) {
	cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.DER[0]}), f.Key)
	cert.Certificate = f.DER[:2]
	return cert, err
}

// controlServer is an httptest server whose connections can all be dropped.
type controlServer struct {
	*httptest.Server
	listener *controlListener
}

// serveControl listens on addr and starts handler's server with start.
func serveControl(addr string, handler http.Handler, start func(*httptest.Server)) (*controlServer, error) {
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, err
	}
	s := &controlServer{Server: httptest.NewUnstartedServer(handler), listener: &controlListener{Listener: ln}}
	s.Server.Listener.Close()
	s.Server.Listener = s.listener
	start(s.Server)
	return s, nil
}

func (s *controlServer) port() int { return s.listener.Addr().(*net.TCPAddr).Port }

func (s *controlServer) close() {
	s.listener.disconnect()
	s.Server.Close()
}

// checkUntrusted runs the C client against a server it must not trust.
func (s *httpsControl) checkUntrusted(ctx context.Context, dir string) (result error) {
	hostpath := filepath.Join(dir, "https-hostinfo.json")
	if err := os.WriteFile(hostpath, []byte("{}"), 0600); err != nil {
		return err
	}
	p, err := startControlProbe(ctx, controlProbeConfig{url: s.tc.ExplicitBaseURL, hostinfo: hostpath, mode: "default", roots: s.roots})
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, p.stop()) }()
	if _, err := p.wait(ctx, func(e controlEvent) bool { return e.Error != "" }); err != nil {
		return err
	}
	if seen := s.transport.reset(); len(seen.requests) != 0 {
		return fmt.Errorf("untrusted HTTPS server received a request: %v", seen.requests)
	}
	fmt.Println("PASS: untrusted HTTPS key discovery rejected before sending a request")
	return nil
}

// checkParity registers the reference daemon, then the C client with the
// same Hostinfo, and compares their transport, registration and map requests.
func (s *httpsControl) checkParity(ctx context.Context, dir string) (result error) {
	name := s.mode.name
	stop, err := controlReference(ctx, filepath.Join(dir, "h-"+name), s.tc.ExplicitBaseURL, "https-"+name, "SSL_CERT_FILE="+s.roots)
	if err != nil {
		return err
	}
	// Only one node needs to be connected while we compare request fields.
	stop()
	baseline, err := s.capture.firstRegistration()
	if err != nil {
		return fmt.Errorf("HTTPS %s reference: %w", name, err)
	}
	hostpath := filepath.Join(dir, "https-hostinfo.json")
	// Exercise TLS backpressure with a request crossing many Noise/TLS records.
	if _, err := writeLargeRouteHostinfo(hostpath, baseline); err != nil {
		return err
	}
	want := s.transport.reset()
	p, err := startControlProbe(ctx, controlProbeConfig{url: s.tc.ExplicitBaseURL, hostinfo: hostpath, mode: "default", roots: s.roots})
	if err != nil {
		return err
	}
	defer func() { fmt.Printf("HTTPS %s ", name); result = errors.Join(result, p.stop()) }()
	if _, err = p.wait(ctx, func(e controlEvent) bool { return e.Poll }); err != nil {
		return err
	}
	if err := s.compareTransport(want, s.transport.reset()); err != nil {
		return err
	}
	nodeKey, err := s.compareRegistration(ctx, baseline)
	if err != nil {
		return err
	}
	if err := s.checkLifecycle(ctx, p, nodeKey); err != nil {
		return err
	}
	fmt.Printf("PASS: HTTPS %s discovery, SNI/ALPN, upgrade, register/map parity, update, pause/resume, logout\n", name)
	return nil
}

func (s *httpsControl) compareTransport(want, got httpsSeen) error {
	if !reflect.DeepEqual(want.requests, got.requests) || !reflect.DeepEqual(want.hellos, got.hellos) {
		return fmt.Errorf("HTTPS %s transport differs: requests %#v want %#v; hellos %#v want %#v",
			s.mode.name, got.requests, want.requests, got.hellos, want.hellos)
	}
	if delay := got.tlsAt.Sub(got.plainAt); s.mode.stallPlain && (delay < 450*time.Millisecond || delay > 2*time.Second) {
		return fmt.Errorf("HTTPS fallback delay %v, want 500 ms", delay)
	}
	if delay := got.tlsAt.Sub(got.keyAt); s.mode.refuseNoALPN && delay >= 450*time.Millisecond {
		return fmt.Errorf("refused HTTP waited %v before TLS", delay)
	}
	return nil
}

// compareRegistration compares the C client's registration and map requests
// with the reference's and returns the C client's node key.
func (s *httpsControl) compareRegistration(ctx context.Context, baseline captured[tailcfg.RegisterRequest]) (key.NodePublic, error) {
	registrations := s.capture.registrations(key.NodePublic{})
	if len(registrations) != 2 {
		return key.NodePublic{}, fmt.Errorf("HTTPS %s registrations: %d, want 2", s.mode.name, len(registrations))
	}
	ours := registrations[1]
	if err := compareControl(baseline, ours, normalizeRegister); err != nil {
		return key.NodePublic{}, err
	}
	nodeKey := ours.body.NodeKey
	if err := sys.WaitFor(ctx, func() (bool, error) {
		return len(s.capture.mapRequests(nodeKey)) >= 2, nil
	}); err != nil {
		return key.NodePublic{}, err
	}
	if err := s.capture.matchMaps(nodeKey, baseline); err != nil {
		return key.NodePublic{}, fmt.Errorf("HTTPS %s: %w", s.mode.name, err)
	}
	return nodeKey, nil
}

// checkLifecycle updates Hostinfo, pauses, resumes and logs out the C client.
func (s *httpsControl) checkLifecycle(ctx context.Context, p *controlProbe, nodeKey key.NodePublic) error {
	if err := p.send(controlUpdateHostinfo); err != nil {
		return err
	}
	if err := sys.WaitFor(ctx, func() (bool, error) {
		return slices.ContainsFunc(s.capture.mapRequests(nodeKey), func(m captured[tailcfg.MapRequest]) bool {
			return m.body.Hostinfo != nil && m.body.Hostinfo.ShieldsUp
		}), nil
	}); err != nil {
		return err
	}
	for _, step := range []struct {
		command string
		done    func(controlEvent) bool
	}{{controlPause, controlPaused}, {controlResume, controlPolling}, {controlLogout, controlLoggedOut}} {
		if _, err := p.command(ctx, step.command, step.done); err != nil {
			return err
		}
	}
	last, err := s.capture.lastRegistration(nodeKey)
	if err != nil {
		return err
	}
	if !last.Expiry.Equal(controlLogoutExpiry) {
		return fmt.Errorf("HTTPS logout expiry differs")
	}
	return nil
}
