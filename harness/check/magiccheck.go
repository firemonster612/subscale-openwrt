// Check magicsock's disco over DERP against Go: a Go peer sends pings through
// the pinned DERP server, some larger than the C client's 4 KiB frame buffer
// as `tailscale ping --size` makes, and must get pongs; a ping with a broken
// MAC must get none. The Go peer is relay capable (magiccheck_relay.go).

package check

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"go4.org/mem"
	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/disco"
	"tailscale.com/net/netmon"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"

	"subscale/harness/sys"
)

func init() { registerModes("magiccheck", modes{"": magiccheck}) }
func magiccheck(ctx context.Context) (result error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	d := derpserver.New(key.NewNode(), logger.Discard)
	defer d.Close()
	srv := httptest.NewUnstartedServer(derpserver.Handler(d))
	srv.Config.ErrorLog = logger.StdLogger(logger.Discard)
	srv.Config.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	srv.StartTLS()
	defer srv.Close()
	defer srv.CloseClientConnections()

	cPriv, goPriv, goDisco := key.NewNode(), key.NewNode(), key.NewDisco()
	host := func(ip string) []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix(ip)} }
	mrMap := &tailcfg.MapResponse{
		Node: &tailcfg.Node{ID: 1, Key: cPriv.Public(), MachineAuthorized: true, Addresses: host("100.64.0.1/32")},
		Peers: []*tailcfg.Node{{ID: 2, Key: goPriv.Public(), DiscoKey: goDisco.Public(), HomeDERP: 1, Cap: 130,
			Addresses: host("100.64.0.2/32"), AllowedIPs: host("100.64.0.2/32")}},
		DERPMap: &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {RegionID: 1, RegionCode: "test",
			Nodes: []*tailcfg.DERPNode{{Name: "1a", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1",
				IPv6: "none", DERPPort: srv.Listener.Addr().(*net.TCPAddr).Port, STUNPort: -1, InsecureForTests: true}}}}},
	}
	if err := checkDERPFailover(ctx, mrMap.DERPMap.Regions[1]); err != nil {
		return err
	}
	mr, err := json.Marshal(mrMap)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "magiccheck")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	mapFile := filepath.Join(dir, "map.json")
	if err := os.WriteFile(mapFile, mr, 0o600); err != nil {
		return err
	}
	privText, _ := cPriv.MarshalText()

	cmd := exec.CommandContext(ctx, sys.NativeBinary("magiccheck"), mapFile, strings.TrimPrefix(string(privText), "privkey:"))
	p, err := startProbe(ctx, probeSpec{name: "c magicsock", cmd: cmd, quit: "q", memory: memoryReported})
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, p.stop()) }()
	discoHex, err := p.next(ctx, "disco ")
	if err != nil {
		return err
	}
	raw, err := hex.DecodeString(discoHex)
	if err != nil || len(raw) != 32 {
		return fmt.Errorf("bad disco key %q", discoHex)
	}
	cDisco := key.DiscoPublicFromRaw32(mem.B(raw))
	if _, err := p.next(ctx, "derps 1"); err != nil {
		return err
	}

	gc, err := derphttp.NewClient(goPriv, srv.URL+"/derp", logger.Discard, netmon.NewStatic())
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	gc.TLSConfig = &tls.Config{RootCAs: pool}
	defer gc.Close()
	if err := gc.Connect(ctx); err != nil {
		return err
	}
	packets := receiveDERPPackets(gc)
	shared := goDisco.Shared(cDisco)
	wantSrc := netip.MustParseAddrPort("127.3.3.40:1")
	peer := derpPeer{gc, packets, goPriv.Public(), goDisco.Public(), shared, cPriv.Public(), cDisco, wantSrc}
	if err := checkDiscoDERP(peer); err != nil {
		return err
	}
	// Fill all candidate slots, then replace the CMM set with a new address.
	var sockets []*net.UDPConn
	var addrs []netip.AddrPort
	for i := 0; i < 9; i++ {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return err
		}
		defer u.Close()
		sockets = append(sockets, u)
		addrs = append(addrs, u.LocalAddr().(*net.UDPAddr).AddrPort())
	}
	if err := checkDiscoCandidates(peer, sockets, addrs); err != nil {
		return err
	}
	fmt.Println("magiccheck: DERP address without a node key: dropped")
	if err := wireGuardOnlyCheck(ctx); err != nil {
		return err
	}
	fmt.Println("magiccheck: PASS")
	return nil
}

func receiveDERPPackets(gc *derphttp.Client) <-chan derp.ReceivedPacket {
	packets := make(chan derp.ReceivedPacket, 16)
	go func() {
		for {
			m, err := gc.Recv()
			if err != nil {
				return
			}
			if p, ok := m.(derp.ReceivedPacket); ok {
				packets <- p
			}
		}
	}()
	return packets
}

func checkDERPFailover(ctx context.Context, region *tailcfg.DERPRegion) error {
	// Reserve then close a port so the first eligible node refuses TCP.
	dead, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	deadPort := dead.Addr().(*net.TCPAddr).Port
	dead.Close()
	region.Nodes = append([]*tailcfg.DERPNode{
		{Name: "stun", RegionID: 1, STUNOnly: true},
		{Name: "dead", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
			DERPPort: deadPort, STUNPort: -1, InsecureForTests: true},
	}, region.Nodes...)
	// Check the pinned region client against the same refusing first node.
	ref := derphttp.NewRegionClient(key.NewNode(), logger.Discard, netmon.NewStatic(), func() *tailcfg.DERPRegion { return region })
	if err := ref.Connect(ctx); err != nil {
		ref.Close()
		return fmt.Errorf("reference region failover: %w", err)
	}
	ref.Close()
	return nil
}

func checkDiscoDERP(peer derpPeer) error {
	for _, c := range []struct {
		padding int
		tamper  bool
	}{{0, false}, {8000, false}, {60000, false}, {8000, true}} {
		txid := stun.NewTxID()
		ping := &disco.Ping{TxID: txid, NodeKey: peer.node, Padding: c.padding}
		pkt := peer.seal(ping)
		if c.tamper {
			pkt[len(pkt)-1] ^= 1
		}
		if err := peer.client.Send(peer.c, pkt); err != nil {
			return err
		}
		wait := 5 * time.Second
		if c.tamper {
			wait = time.Second
		}
		select {
		case p := <-peer.packets:
			if c.tamper {
				return fmt.Errorf("pong for a ping with a broken MAC (%d bytes)", len(pkt))
			}
			if err := checkPong(p, peer.c, peer.cDisco, peer.shared, txid, peer.cSrc); err != nil {
				return fmt.Errorf("%d-byte ping: %w", len(pkt), err)
			}
			fmt.Printf("magiccheck: %d-byte ping over DERP: pong\n", len(pkt))
		case <-time.After(wait):
			if !c.tamper {
				return fmt.Errorf("no pong for a %d-byte ping", len(pkt))
			}
			fmt.Printf("magiccheck: %d-byte ping with a broken MAC: no pong\n", len(pkt))
		}
	}
	return nil
}

func checkDiscoCandidates(peer derpPeer, sockets []*net.UDPConn, addrs []netip.AddrPort) error {
	sendCMM := func(addrs []netip.AddrPort) error {
		return peer.client.Send(peer.c, peer.seal(&disco.CallMeMaybe{MyNumber: addrs}))
	}
	readPing := func(u *net.UDPConn) (*net.UDPAddr, error) {
		u.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 512)
		n, from, err := u.ReadFromUDP(buf)
		if err != nil {
			return nil, err
		}
		if n < 38 {
			return nil, fmt.Errorf("short disco ping: %d bytes", n)
		}
		plain, ok := peer.shared.Open(buf[38:n])
		if !ok {
			return nil, errors.New("UDP discovery ping did not authenticate")
		}
		m, err := disco.Parse(plain)
		if _, ok := m.(*disco.Ping); err != nil || !ok {
			return nil, fmt.Errorf("want disco ping, got %T: %v", m, err)
		}
		return from, nil
	}
	if err := sendCMM(addrs[:8]); err != nil {
		return err
	}
	for _, u := range sockets[:8] {
		if _, err := readPing(u); err != nil {
			return fmt.Errorf("initial CMM: %w", err)
		}
	}
	if err := sendCMM(addrs[8:]); err != nil {
		return err
	}
	if _, err := readPing(sockets[8]); err != nil {
		return fmt.Errorf("replacement CMM: %w", err)
	}
	fmt.Println("magiccheck: full CMM replacement: discovered")

	// A new authenticated UDP source must survive a full candidate table.
	if err := sendCMM(addrs[:8]); err != nil {
		return err
	}
	var cUDP *net.UDPAddr
	var err error
	for _, u := range sockets[:8] {
		cUDP, err = readPing(u)
		if err != nil {
			return err
		}
	}
	txid := stun.NewTxID()
	pkt := peer.seal(&disco.Ping{TxID: txid, NodeKey: peer.node})
	if _, err := sockets[8].WriteToUDP(pkt, cUDP); err != nil {
		return err
	}
	buf := make([]byte, 512)
	sockets[8].SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := sockets[8].ReadFromUDP(buf)
	if err != nil {
		return err
	}
	if err := checkPong(derp.ReceivedPacket{Source: peer.c, Data: buf[:n]}, peer.c, peer.cDisco, peer.shared, txid, addrs[8]); err != nil {
		return err
	}
	// Removing the old CMM set leaves the newly learned source to discover.
	if err := sendCMM(nil); err != nil {
		return err
	}
	if _, err := readPing(sockets[8]); err != nil {
		return fmt.Errorf("NAT rebinding candidate: %w", err)
	}
	fmt.Println("magiccheck: authenticated NAT rebinding at capacity: discovered")
	if err := magicRelayDERPCheck(peer, cUDP); err != nil {
		return err
	}
	return nil
}

func checkPong(p derp.ReceivedPacket, from key.NodePublic, sender key.DiscoPublic, shared key.DiscoShared, txid stun.TxID, src netip.AddrPort) error {
	head := len(disco.Magic) + 32
	if p.Source != from || len(p.Data) < head || string(p.Data[:len(disco.Magic)]) != disco.Magic ||
		key.DiscoPublicFromRaw32(mem.B(p.Data[len(disco.Magic):head])) != sender {
		return errors.New("reply is not disco from the C node")
	}
	payload, ok := shared.Open(p.Data[head:])
	if !ok {
		return errors.New("reply does not open")
	}
	m, err := disco.Parse(payload)
	if err != nil {
		return err
	}
	pong, ok := m.(*disco.Pong)
	if !ok || pong.TxID != txid || pong.Src != src {
		return fmt.Errorf("reply %#v, want pong %x from %v", m, txid, src)
	}
	return nil
}
