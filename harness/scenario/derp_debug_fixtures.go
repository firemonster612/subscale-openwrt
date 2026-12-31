// Give DERP probes a pinned certificate, a bounded IPv6 failure and a captive portal.

package scenario

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"subscale/harness/sys"

	"go4.org/mem"
	"tailscale.com/derp"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func prepareDebugNode(r *scenarioRun, n *node) error {
	if err := prepareProxyNode(r, n); err != nil {
		return err
	}
	// The first resolver refuses the request. NXDOMAIN comes from the bridge.
	conf := "nameserver ::1\nnameserver " + bridgeIP + "\n"
	return os.WriteFile(filepath.Join(n.dir, "dns-etc/resolv.conf"), []byte(conf), 0644)
}

func debugWaitHome(ctx context.Context, n *node, want string) error {
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return sys.WaitFor(wait, func() (bool, error) {
		status, err := n.status(wait)
		if err != nil {
			return false, err
		}
		return status.Self.Relay == want, nil
	})
}

func debugProbeFixture(ctx context.Context, t *topology, n *node) error {
	listener, err := net.Listen("tcp4", bridgeIP+":80")
	if err != nil {
		return err
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})}
	go func() { _ = server.Serve(listener) }()
	t.cleanup = append(t.cleanup, func() { _ = server.Close() })
	nodeKey, err := n.nodeKey(ctx)
	if err != nil {
		return err
	}
	dm := t.control.DERPMap.Clone()
	for _, region := range dm.Regions {
		for _, node := range region.Nodes {
			node.CertName = t.derpCertPin
			node.IPv6 = "::1"
		}
	}
	if !t.control.AddRawMapResponse(nodeKey, &tailcfg.MapResponse{DERPMap: dm}) {
		return fmt.Errorf("inject diagnostic DERP map")
	}
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return sys.WaitFor(wait, func() (bool, error) {
		code, body, err := n.localAPIRequest(wait, "GET", "/localapi/v0/derpmap", "")
		return code == 200 && strings.Contains(body, t.derpCertPin), err
	})
}

func debugDERPFailures(r scenarioRun, n *node) error {
	dns, err := net.ListenPacket("udp4", bridgeIP+":53")
	if err != nil {
		return err
	}
	defer dns.Close()
	go func() {
		var packet [512]byte
		for {
			size, peer, err := dns.ReadFrom(packet[:])
			if err != nil {
				return
			}
			if out := proxyDNSAnswer(packet[:size]); out != nil {
				_, _ = dns.WriteTo(out, peer)
			}
		}
	}()
	const missing = "missing.subscale.test."
	dm := r.t.control.DERPMap.Clone()
	badPin := *dm.Regions[1].Nodes[0]
	badPin.Name, badPin.RegionID = "77a", 77
	badPin.CertName = "sha256-raw:" + strings.Repeat("0", 64)
	badPin.IPv6 = "2001:db8::42"
	untrusted := badPin
	untrusted.Name, untrusted.CertName, untrusted.IPv6 = "77b", "", "::1"
	wrongName := untrusted
	wrongName.Name, wrongName.CertName = "77e", "wrong.subscale.test"
	dm.Regions[77] = &tailcfg.DERPRegion{
		RegionID: 77, RegionCode: "failure", RegionName: "Failure", NoMeasureNoHome: true,
		Nodes: []*tailcfg.DERPNode{
			&badPin, &untrusted, &wrongName,
			{Name: "77c", RegionID: 77, HostName: missing, DERPPort: 9},
			{Name: "77d", RegionID: 77, HostName: missing, STUNOnly: true},
		},
	}
	dm.Regions[78] = &tailcfg.DERPRegion{
		RegionID: 78, RegionCode: "silent-stun", RegionName: "Silent STUN", NoMeasureNoHome: true,
		Nodes: []*tailcfg.DERPNode{{
			Name: "78a", RegionID: 78, HostName: bridgeIP, IPv4: bridgeIP, STUNPort: 9, STUNOnly: true,
		}},
	}
	if err := debugDERPRejected(r, dm); err != nil {
		return err
	}
	var clientInfo atomic.Uint32
	if err := debugDERPGreetings(r, dm, &clientInfo); err != nil {
		return err
	}
	if err := debugDERPReplyFromOtherPort(r, dm); err != nil {
		return err
	}
	const stunUnreachable = "192.0.2.83"
	if err := sys.IP(r.ctx, "-n", n.netns(), "route", "add", "unreachable", stunUnreachable); err != nil {
		return err
	}
	dm.Regions[83] = &tailcfg.DERPRegion{
		RegionID: 83, RegionCode: "stun-send-error", NoMeasureNoHome: true,
		Nodes: []*tailcfg.DERPNode{{Name: "83a", RegionID: 83, HostName: bridgeIP, IPv4: stunUnreachable, STUNOnly: true}},
	}
	if err := debugDERPPlainTLS(r, dm); err != nil {
		return err
	}
	dialPort, err := debugDERPDialFailure(r, dm)
	if err != nil {
		return err
	}
	key, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	if !r.t.control.AddRawMapResponse(key, &tailcfg.MapResponse{DERPMap: dm}) {
		return fmt.Errorf("inject failing diagnostic DERP region")
	}
	wait, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	if err := sys.WaitFor(wait, func() (bool, error) {
		status, body, err := n.localAPIRequest(wait, "GET", "/localapi/v0/derpmap", "")
		return status == 200 && strings.Contains(body, missing), err
	}); err != nil {
		return err
	}
	captiveTime := regexp.MustCompile(`(/generate_204\?t=)\d+`)
	if err := debugDERPFailureReports(r, n, captiveTime); err != nil {
		return err
	}
	infoCtx, infoDone := context.WithTimeout(r.ctx, 2*time.Second)
	defer infoDone()
	if err := sys.WaitFor(infoCtx, func() (bool, error) {
		return clientInfo.Load() == 10, nil // five connections each for CLI and LocalAPI
	}); err != nil {
		return fmt.Errorf("received %d valid diagnostic ClientInfo frames: %w", clientInfo.Load(), err)
	}
	code, body, err := n.localAPIRequest(r.ctx, "POST", "/localapi/v0/debug-derp-region?region=dial-failure", "")
	want := fmt.Sprintf("dial tcp4 %s:%d: connect: connection refused", bridgeIP, dialPort)
	if err != nil || code != 200 || strings.Count(body, want) != 5 {
		return fmt.Errorf("DERP diagnostic dial failure: want five %q errors, got HTTP %d %q (%v)", want, code, body, err)
	}
	r.record("debug.derp-dial-failure", captiveTime.ReplaceAllString(body, "${1}<time>"))
	return nil
}

func debugDERPFailureReports(r scenarioRun, n *node, captiveTime *regexp.Regexp) error {
	for _, name := range []string{
		"failure", "+77", "missing-\"quoted", "silent-stun", "rejected", "bad-greeting",
		"different-keys", "closed-greeting", "stun-send-error", "stun-other-port", "plain-tls",
	} {
		out, stderr, exit, err := n.cli(r.ctx, "debug", "derp", name)
		if err != nil || exit != 0 {
			return fmt.Errorf("debug derp %q: exit %d, stderr %q, %v", name, exit, stderr, err)
		}
		r.record("debug.derp-failure-cli", captiveTime.ReplaceAllString(out, "${1}<time>"))
		path := "/localapi/v0/debug-derp-region?region=" + url.QueryEscape(name)
		resp, err := n.localAPIClient().stream(r.ctx, "POST", path, nil, nil, 8*time.Second)
		if err != nil {
			return err
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 {
			return fmt.Errorf("debug-derp-region %q: HTTP %d %q %v", name, resp.StatusCode, body, err)
		}
		r.record("debug.derp-failure-api", captiveTime.ReplaceAllString(string(body), "${1}<time>"))
	}
	return nil
}

// Accept the TLS precheck, then leave the node's port closed for all five DERP dials.
func debugDERPDialFailure(r scenarioRun, dm *tailcfg.DERPMap) (int, error) {
	s, err := sys.ListenServer(bridgeIP, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if err != nil {
		return 0, err
	}
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			_ = s.Listener.Close()
		}
	}
	s.StartTLS()
	r.t.cleanup = append(r.t.cleanup, s.Close)
	const id = 86
	node := *dm.Regions[1].Nodes[0]
	node.Name, node.RegionID, node.IPv6 = "86a", id, "127.0.0.1"
	node.DERPPort = s.Listener.Addr().(*net.TCPAddr).Port
	node.CertName = fmt.Sprintf("sha256-raw:%x", sha256.Sum256(s.Certificate().Raw))
	dm.Regions[id] = &tailcfg.DERPRegion{
		RegionID: id, RegionCode: "dial-failure", NoMeasureNoHome: true, Nodes: []*tailcfg.DERPNode{&node},
	}
	return node.DERPPort, nil
}

func debugDERPRejected(r scenarioRun, dm *tailcfg.DERPMap) error {
	s, err := sys.ListenServer(bridgeIP, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("DERP unavailable\x00\n" + strings.Repeat("x", 1024)))
	}))
	if err != nil {
		return err
	}
	s.StartTLS()
	r.t.cleanup = append(r.t.cleanup, s.Close)
	const id = 79
	node := *dm.Regions[1].Nodes[0]
	node.Name, node.RegionID = "79a", id
	node.DERPPort = s.Listener.Addr().(*net.TCPAddr).Port
	node.CertName = fmt.Sprintf("sha256-raw:%x", sha256.Sum256(s.Certificate().Raw))
	node.IPv6 = "::1"
	dm.Regions[id] = &tailcfg.DERPRegion{
		RegionID: id, RegionCode: "rejected", NoMeasureNoHome: true, Nodes: []*tailcfg.DERPNode{&node},
	}
	return nil
}

// A greeting and a successfully written ClientInfo are enough for the reference's
// diagnostic connection. These servers never send ServerInfo.
func debugDERPGreetings(r scenarioRun, dm *tailcfg.DERPMap, clientInfo *atomic.Uint32) error {
	for i, code := range []string{"bad-greeting", "different-keys", "closed-greeting"} {
		keys := [2]key.NodePrivate{key.NewNode(), key.NewNode()}
		var count atomic.Uint32
		s, err := sys.ListenServer(bridgeIP, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			conn, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n")
			var serverKey key.NodePrivate
			switch code {
			case "bad-greeting":
				_ = derp.WriteFrameHeader(rw.Writer, derp.FrameServerKey, 0)
			case "different-keys":
				_ = derp.WriteFrameHeader(rw.Writer, derp.FrameServerKey, uint32(len(derp.Magic)+32))
				_, _ = rw.WriteString(derp.Magic)
				serverKey = keys[count.Add(1)%2]
				_, _ = rw.Write(serverKey.Public().AppendTo(nil))
				// A diagnostic must finish sending ClientInfo before receiving later frames.
				_ = derp.WriteFrameHeader(rw.Writer, derp.FrameServerInfo, 0)
			}
			_ = rw.Flush()
			if code == "different-keys" {
				frameType, n, err := derp.ReadFrameHeader(rw.Reader)
				if err != nil || frameType != derp.FrameClientInfo || n <= 32 || n > 1024 {
					return
				}
				frame := make([]byte, n)
				if _, err := io.ReadFull(rw, frame); err != nil {
					return
				}
				pub := key.NodePublicFromRaw32(mem.B(frame[:32]))
				if info, ok := serverKey.OpenFrom(pub, frame[32:]); ok && string(info) == `{"version":2,"CanAckPings":false}` {
					clientInfo.Add(1)
				}
			}
		}))
		if err != nil {
			return err
		}
		s.StartTLS()
		r.t.cleanup = append(r.t.cleanup, s.Close)
		id := tailcfg.DERPRegionID(80 + i)
		node := *dm.Regions[1].Nodes[0]
		node.Name, node.RegionID = fmt.Sprintf("%da", id), id
		node.DERPPort = s.Listener.Addr().(*net.TCPAddr).Port
		node.CertName = fmt.Sprintf("sha256-raw:%x", sha256.Sum256(s.Certificate().Raw))
		node.IPv6 = "::1"
		dm.Regions[id] = &tailcfg.DERPRegion{
			RegionID: id, RegionCode: code, NoMeasureNoHome: true, Nodes: []*tailcfg.DERPNode{&node},
		}
	}
	return nil
}

// An HTTP response on the TLS port exercises the record error, independent of X.509.
func debugDERPPlainTLS(r scenarioRun, dm *tailcfg.DERPMap) error {
	listener, err := net.Listen("tcp4", bridgeIP+":0")
	if err != nil {
		return err
	}
	r.t.cleanup = append(r.t.cleanup, func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
			_, _ = io.Copy(io.Discard, conn)
			conn.Close()
		}
	}()
	const id = 85
	node := *dm.Regions[1].Nodes[0]
	node.Name, node.RegionID, node.IPv6 = "85a", id, "::1"
	node.DERPPort = listener.Addr().(*net.TCPAddr).Port
	dm.Regions[id] = &tailcfg.DERPRegion{
		RegionID: id, RegionCode: "plain-tls", NoMeasureNoHome: true, Nodes: []*tailcfg.DERPNode{&node},
	}
	return nil
}

func debugDERPReplyFromOtherPort(r scenarioRun, dm *tailcfg.DERPMap) error {
	addr := &net.UDPAddr{IP: net.ParseIP(bridgeIP)}
	requests, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return err
	}
	r.t.cleanup = append(r.t.cleanup, func() { _ = requests.Close() })
	replies, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return err
	}
	r.t.cleanup = append(r.t.cleanup, func() { _ = replies.Close() })
	go func() {
		var packet [512]byte
		for {
			n, source, err := requests.ReadFromUDPAddrPort(packet[:])
			if err != nil {
				return
			}
			if id, err := stun.ParseBindingRequest(packet[:n]); err == nil {
				_, _ = replies.WriteToUDPAddrPort(stun.Response(id, source), source)
			}
		}
	}()
	const id = 84
	dm.Regions[id] = &tailcfg.DERPRegion{
		RegionID: id, RegionCode: "stun-other-port", NoMeasureNoHome: true,
		Nodes: []*tailcfg.DERPNode{{
			Name: "84a", RegionID: id, HostName: bridgeIP, IPv4: bridgeIP,
			STUNPort: requests.LocalAddr().(*net.UDPAddr).Port, STUNOnly: true,
		}},
	}
	return nil
}
