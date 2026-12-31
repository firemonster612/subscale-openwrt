// Compare real daemon requests and exercise the public C control client.

package check

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"

	"subscale/harness/sys"
)

// test/control/controlcheck.c fills the private key with byte index + 65;
// TestConstantsMatchC ties it to the C source.
const controlNodeKeySeed = 65

// controlLogoutExpiry is the expiry src/control/control_request.c sends for
// GOAL_LOGOUT; TestConstantsMatchC ties it to the C source.
var controlLogoutExpiry = time.Date(1970, 1, 1, 0, 2, 3, 0, time.UTC)

func init() { registerModes("controlcheck", modes{"": controlcheck}) }

func controlcheck(ctx context.Context) (result error) {
	ctx, cancel := context.WithTimeout(ctx, 80*time.Second)
	defer cancel()
	// Through ipn, so it cannot be a unit test of control; test/control/unit_control_steps.c
	// drives the rest of the session's steps.
	cmd := exec.CommandContext(ctx, sys.NativeBinary("controlcheck"), "--unsaved-key-logout")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("logout of an unsaved node key: %w: %s", err, out)
	}
	dir, err := sys.ResultDir()
	if err != nil {
		return err
	}
	fmt.Println("controlcheck artifacts:", dir)
	if err := checkRegistrationError(ctx, dir); err != nil {
		return err
	}
	derpMap, closeDERP, err := controlDERP()
	if err != nil {
		return err
	}
	defer closeDERP()
	for _, mode := range httpsModes {
		if err := checkHTTPSControl(ctx, dir, derpMap, mode); err != nil {
			return err
		}
	}
	s := &controlSession{dir: dir, capture: newControlCapture()}
	defer func() { result = errors.Join(result, s.close()) }()
	if err := s.start(ctx, derpMap); err != nil {
		return err
	}
	for _, check := range []func(context.Context) error{s.checkRegisterMap, s.checkHostinfoUpdate, s.checkDeltaRestart, s.checkLogin} {
		if err := check(ctx); err != nil {
			return err
		}
	}
	return checkInvalidHosts(ctx, s.hostpath)
}

// controlSession is the C control client registered with a plain-HTTP
// testcontrol beside two reference daemons. Its checks run in order, each
// continuing from the state the previous one left.
type controlSession struct {
	dir      string
	capture  *controlCapture
	tc       *testcontrol.Server
	address  string
	server   *httptest.Server
	listener *controlListener
	// rejectLite fails the next lite map update; rejectKey the next /key fetch.
	rejectLite, rejectKey atomic.Bool
	keyRequests           atomic.Int32
	stopBaseline          func()
	stopPeer              func()
	baseline              captured[tailcfg.RegisterRequest] // The baseline daemon's registration.
	hostinfo              captured[*tailcfg.Hostinfo]       // Its Hostinfo, with many routes added.
	hostpath              string
	nk                    key.NodePublic // The C client's fixed node key.
	probe                 *controlProbe
}

// start serves testcontrol, registers the two reference daemons and prepares
// the C client's Hostinfo from the baseline's. close undoes whatever started.
func (s *controlSession) start(ctx context.Context, derpMap *tailcfg.DERPMap) error {
	s.tc = &testcontrol.Server{AllOnline: true, AllNodesSameUser: true, Logf: logger.Discard, DERPMap: derpMap, MaybeRejectRequest: s.intercept}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	s.address = ln.Addr().String()
	s.tc.ExplicitBaseURL = "http://" + s.address
	s.serve(ln)
	if s.stopBaseline, err = controlReference(ctx, filepath.Join(s.dir, "baseline"), s.tc.ExplicitBaseURL, "control-baseline"); err != nil {
		return err
	}
	if s.stopPeer, err = controlReference(ctx, filepath.Join(s.dir, "peer"), s.tc.ExplicitBaseURL, "control-peer"); err != nil {
		return err
	}
	registrations := s.capture.registrations(key.NodePublic{})
	i := slices.IndexFunc(registrations, func(r captured[tailcfg.RegisterRequest]) bool {
		return r.body.Hostinfo != nil && r.body.Hostinfo.Hostname == "control-baseline"
	})
	if i < 0 {
		return fmt.Errorf("reference registration not captured")
	}
	s.baseline = registrations[i]
	s.hostpath = filepath.Join(s.dir, "hostinfo.json")
	// Exercise registration and subsequent updates across many Noise records.
	if s.hostinfo, err = writeLargeRouteHostinfo(s.hostpath, s.baseline); err != nil {
		return err
	}
	s.nk = fixedNodeKey(controlNodeKeySeed).Public()
	return nil
}

// close stops the client, the reference daemons and the server, in that order,
// then saves every captured request.
func (s *controlSession) close() error {
	var err error
	if s.probe != nil {
		err = s.probe.stop()
	}
	if s.stopPeer != nil {
		s.stopPeer()
	}
	if s.stopBaseline != nil {
		s.stopBaseline()
	}
	if s.server != nil {
		s.listener.disconnect()
		s.server.Close()
	}
	return errors.Join(err, s.capture.save(filepath.Join(s.dir, "requests.json")))
}

// intercept captures every request and fails a lite map update once rejectLite is set.
func (s *controlSession) intercept(r *http.Request) (int, string, string) {
	status, retry, msg := s.capture.intercept(r)
	if status != 0 || r.URL.Path != "/machine/map" {
		return status, retry, msg
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return 400, "", err.Error()
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if bytes.Contains(body, []byte(`"OmitPeers":true`)) && s.rejectLite.CompareAndSwap(true, false) {
		return 503, "1", "retry Hostinfo update"
	}
	return 0, "", ""
}

// serve starts testcontrol on ln; a set rejectKey fails one /key response with 500.
func (s *controlSession) serve(ln net.Listener) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/key" {
			s.keyRequests.Add(1)
			if s.rejectKey.CompareAndSwap(true, false) {
				response := httptest.NewRecorder()
				s.tc.ServeHTTP(response, r)
				w.WriteHeader(500)
				_, _ = w.Write(response.Body.Bytes())
				return
			}
		}
		s.tc.ServeHTTP(w, r)
	})
	s.listener = &controlListener{Listener: ln}
	s.server = httptest.NewUnstartedServer(handler)
	s.server.Listener.Close()
	s.server.Listener = s.listener
	s.server.Start()
}

// checkRegisterMap starts the C client, which must refetch a failed /key, and
// compares its registration and map requests with the baseline's.
func (s *controlSession) checkRegisterMap(ctx context.Context) error {
	beforeKey := s.keyRequests.Load()
	s.rejectKey.Store(true)
	var err error
	if s.probe, err = startControlProbe(ctx, controlProbeConfig{url: s.tc.ExplicitBaseURL, hostinfo: s.hostpath, mode: "default"}); err != nil {
		return err
	}
	first, err := s.probe.wait(ctx, func(e controlEvent) bool { return e.Poll && e.Peers == 2 })
	if err != nil {
		return err
	}
	if s.keyRequests.Load()-beforeKey < 2 {
		return fmt.Errorf("used server key from a failed HTTP response")
	}
	node := s.tc.Node(s.nk)
	if node == nil {
		return fmt.Errorf("server has no C node")
	}
	var expected []string
	for _, a := range node.Addresses {
		expected = append(expected, a.Addr().String())
	}
	if !reflect.DeepEqual(first.Addresses, expected) {
		return fmt.Errorf("self addresses %v, want %v", first.Addresses, expected)
	}
	var peerKeys []string
	for _, peer := range s.tc.AllNodes() {
		if peer.Key != s.nk {
			peerKeys = append(peerKeys, peer.Key.String())
		}
	}
	slices.Sort(peerKeys)
	slices.Sort(first.PeerKeys)
	if !slices.Equal(first.PeerKeys, peerKeys) {
		return fmt.Errorf("peer identities %v, want %v", first.PeerKeys, peerKeys)
	}
	ours := s.capture.registrations(s.nk)
	if len(ours) != 1 {
		return fmt.Errorf("expected one registration, got %d", len(ours))
	}
	if err = compareControl(s.baseline, ours[0], normalizeRegister); err != nil {
		return err
	}
	if err := compareRegisterHostinfo(s.hostinfo, ours[0]); err != nil {
		return err
	}
	if err = sys.WaitFor(ctx, func() (bool, error) {
		maps := s.capture.mapRequests(s.nk)
		stream := slices.ContainsFunc(maps, func(m captured[tailcfg.MapRequest]) bool { return m.body.Stream })
		lite := slices.ContainsFunc(maps, func(m captured[tailcfg.MapRequest]) bool { return m.body.OmitPeers })
		return stream && lite, nil
	}); err != nil {
		return err
	}
	if err = s.capture.matchMaps(s.nk, s.baseline); err != nil {
		return err
	}
	fmt.Println("PASS: register/map fields and verbatim register Hostinfo; endpoint fields deferred (client advertises none)")
	return nil
}

func (s *controlSession) hostinfoUpdateObserved(previousMaps int) (bool, error) {
	maps := s.capture.mapRequests(s.nk)
	if len(maps) <= previousMaps {
		return false, nil
	}
	updates := 0
	for _, m := range maps[previousMaps:] {
		if m.body.OmitPeers && !m.body.Stream && m.body.Hostinfo != nil && m.body.Hostinfo.ShieldsUp {
			updates++
		}
	}
	if updates < 2 {
		return false, nil
	}
	node := s.tc.Node(s.nk)
	if node == nil {
		return false, fmt.Errorf("server has no C node after Hostinfo updates")
	}
	return node.Hostinfo.ShieldsUp(), nil
}

// checkHostinfoUpdate retries a changed Hostinfo after a transient failure,
// using the same input buffer.
func (s *controlSession) checkHostinfoUpdate(ctx context.Context) error {
	previousMaps := len(s.capture.mapRequests(s.nk))
	s.rejectLite.Store(true)
	if _, err := s.probe.command(ctx, controlUpdateHostinfo, func(e controlEvent) bool { return strings.Contains(e.Error, "http 503") }); err != nil {
		return err
	}
	if err := sys.WaitFor(ctx, func() (bool, error) {
		return s.hostinfoUpdateObserved(previousMaps)
	}); err != nil {
		return err
	}
	if len(s.capture.registrations(s.nk)) != 1 {
		return fmt.Errorf("hostinfo update repeated registration")
	}
	if _, err := s.probe.wait(ctx, func(e controlEvent) bool { return e.Poll && e.Error == "" }); err != nil {
		return err
	}
	// Both commands in one write: the unchanged Hostinfo must not send another update.
	if _, err := s.probe.command(ctx, controlUpdateHostinfo+controlPause, func(e controlEvent) bool { return controlPaused(e) && e.Error == "" }); err != nil {
		return err
	}
	if _, err := s.probe.command(ctx, controlResume, controlPolling); err != nil {
		return err
	}
	// test/control/controlcheck.c drives one changed Hostinfo. Count the
	// initial lite request, the rejected change and its retry.
	const expectedLiteUpdates = 3
	liteCount := 0
	for _, m := range s.capture.mapRequests(s.nk) {
		if m.body.OmitPeers {
			liteCount++
		}
	}
	if liteCount != expectedLiteUpdates {
		return fmt.Errorf("unchanged Hostinfo repeated lite update: got %d, want %d", liteCount, expectedLiteUpdates)
	}
	fmt.Println("PASS: in-place Hostinfo update, 503 retry, unchanged Hostinfo, pause/resume")
	return nil
}

// checkDeltaRestart injects a delta rather than accepting a subsequent full
// snapshot as delta evidence, then restarts the server under the client.
func (s *controlSession) checkDeltaRestart(ctx context.Context) error {
	added := &tailcfg.Node{
		ID:                9001,
		StableID:          "control-delta",
		Key:               key.NewNode().Public(),
		DiscoKey:          key.NewDisco().Public(),
		Name:              "delta-peer",
		MachineAuthorized: true,
		Addresses:         []netip.Prefix{netip.MustParsePrefix("100.64.99.1/32")},
		AllowedIPs:        []netip.Prefix{netip.MustParsePrefix("100.64.99.1/32")},
	}
	if !s.tc.AddRawMapResponse(s.nk, &tailcfg.MapResponse{PeersChanged: []*tailcfg.Node{added}}) {
		return fmt.Errorf("could not inject peer delta")
	}
	if _, err := s.probe.wait(ctx, func(e controlEvent) bool {
		return e.Poll && e.Peers == 3 && slices.Contains(e.PeerKeys, added.Key.String())
	}); err != nil {
		return err
	}
	if !s.tc.AddRawMapResponse(s.nk, &tailcfg.MapResponse{KeepAlive: true}) {
		return fmt.Errorf("could not inject keepalive")
	}
	// Restart the listening server with the same in-memory testcontrol state.
	s.listener.disconnect()
	s.server.Close()
	errorsSeen := []uint64{}
	for len(errorsSeen) < 3 {
		e, err := s.probe.wait(ctx, func(e controlEvent) bool { return e.Error != "" })
		if err != nil {
			return err
		}
		errorsSeen = append(errorsSeen, e.Time)
	}
	for i := 1; i < len(errorsSeen); i++ {
		// Retry n follows error n. Scheduling may add latency but must never busy-loop.
		base := uint64(i * i * 10)
		if errorsSeen[i]-errorsSeen[i-1] < base/2 {
			return fmt.Errorf("reconnect did not back off: %v", errorsSeen)
		}
	}
	ln, err := net.Listen("tcp4", s.address)
	if err != nil {
		return err
	}
	s.serve(ln)
	if err = s.tc.AwaitNodeInMapRequest(ctx, s.nk); err != nil {
		return err
	}
	// AddRawMapResponse suppresses automatic snapshots, even after reconnect.
	var peers []*tailcfg.Node
	for _, peer := range s.tc.AllNodes() {
		if peer.Key != s.nk {
			peers = append(peers, peer)
		}
	}
	if !s.tc.AddRawMapResponse(s.nk, &tailcfg.MapResponse{Node: s.tc.Node(s.nk), Peers: peers}) {
		return fmt.Errorf("could not seed restarted raw map stream")
	}
	if _, err = s.probe.wait(ctx, func(e controlEvent) bool { return e.Poll }); err != nil {
		return err
	}
	if _, err = s.probe.command(ctx, controlLogout, controlLoggedOut); err != nil {
		return err
	}
	last, err := s.capture.lastRegistration(s.nk)
	if err != nil {
		return err
	}
	if !last.Expiry.Equal(controlLogoutExpiry) {
		return fmt.Errorf("logout expiry differs: %v", last)
	}
	fmt.Println("PASS: peer delta, keepalive, server restart with backoff, logout expiry")
	return nil
}

// checkInvalidHosts runs the C client against control URLs it must refuse.
func checkInvalidHosts(ctx context.Context, hostpath string) error {
	for _, url := range []string{"http://evil\r\n.invalid", "http://user@localhost", "http://[::1]:0", "http://localhost/path"} {
		cmd := exec.CommandContext(ctx, sys.NativeBinary("controlcheck"), url, hostpath, "", "reject")
		output, e := cmd.CombinedOutput()
		if e != nil {
			return fmt.Errorf("expected rejection of %q: %w: %s", url, e, output)
		}
	}
	fmt.Println("PASS: invalid-host rejection")
	return nil
}
