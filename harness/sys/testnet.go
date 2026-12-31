// Serve the test control, DERP and STUN services the daemons under test log in to.

package sys

import (
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"

	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// ListenServer returns an unstarted server for h that listens on ip at a port the
// kernel picks. The caller sets TLS or HTTP/2 if it needs them, starts it and closes it.
func ListenServer(ip string, h http.Handler) (*httptest.Server, error) {
	ln, err := net.Listen("tcp4", net.JoinHostPort(ip, "0"))
	if err != nil {
		return nil, err
	}
	s := httptest.NewUnstartedServer(h)
	s.Listener.Close()
	s.Listener = ln
	return s, nil
}

// TestDERP is a one-region DERP server and STUN responder on one address, as
// integration.RunDERPAndSTUN starts them. That helper needs a testing.TB, which a CLI
// cannot construct; the protocols are still the upstream derpserver and stun packages.
type TestDERP struct {
	// Map is the DERP map naming this server as region 1, node "t1".
	Map *tailcfg.DERPMap
	// CertPin is the "sha256-raw:" pin of the server's self-signed certificate.
	CertPin string
	server  *derpserver.Server
	https   *httptest.Server
	stun    *net.UDPConn
	done    chan struct{}
}

// StartDERP starts a TestDERP on ip. The caller closes it.
func StartDERP(ip string) (*TestDERP, error) {
	d := &TestDERP{server: derpserver.New(key.NewNode(), logger.Discard), done: make(chan struct{})}
	https, err := ListenServer(ip, derpserver.AddWebSocketSupport(d.server, derpserver.Handler(d.server)))
	if err != nil {
		d.server.Close()
		return nil, err
	}
	https.Config.ErrorLog = logger.StdLogger(logger.Discard)
	https.Config.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	https.StartTLS()
	d.https = https
	d.CertPin = fmt.Sprintf("sha256-raw:%x", sha256.Sum256(https.Certificate().Raw))
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		https.Close()
		d.server.Close()
		return nil, err
	}
	d.stun = pc
	go d.serveSTUN()
	d.Map = &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: {RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
			Name: "t1", RegionID: 1, HostName: ip, IPv4: ip, IPv6: "none",
			STUNPort: pc.LocalAddr().(*net.UDPAddr).Port, DERPPort: https.Listener.Addr().(*net.TCPAddr).Port,
			InsecureForTests: true, STUNTestIP: ip,
		}}},
	}}
	return d, nil
}

// serveSTUN answers binding requests until the socket closes.
func (d *TestDERP) serveSTUN() {
	defer close(d.done)
	buf := make([]byte, 64<<10)
	for {
		n, src, err := d.stun.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		txid, err := stun.ParseBindingRequest(buf[:n])
		if err == nil {
			_, _ = d.stun.WriteToUDPAddrPort(stun.Response(txid, src), src)
		}
	}
}

// Close stops STUN, then the HTTPS server and its connections, then the DERP server.
func (d *TestDERP) Close() {
	d.stun.Close()
	<-d.done
	d.https.CloseClientConnections()
	d.https.Close()
	d.server.Close()
}
