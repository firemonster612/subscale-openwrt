// The DERP magic address 127.3.3.40 names a DERP region but no node key. A peer that
// puts it in a CallMeMaybeVia, for the region the C node is connected to (1) or for none
// (999), or that pings the C node over UDP from it, so the pong would go to region 1
// without a key, must not stop the C node answering pings over DERP.

package check

import (
	"fmt"
	"net"
	"net/netip"
	"time"

	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/disco"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// derpPeer is the Go peer talking disco to the C node over DERP.
type derpPeer struct {
	client  *derphttp.Client
	packets <-chan derp.ReceivedPacket
	node    key.NodePublic
	disco   key.DiscoPublic
	shared  key.DiscoShared
	c       key.NodePublic
	cDisco  key.DiscoPublic
	cSrc    netip.AddrPort // where the C node sees our DERP packets come from
}

func (p derpPeer) seal(m disco.Message) []byte {
	sender := p.disco.AppendTo(nil)
	return append(append([]byte(disco.Magic), sender...), p.shared.Seal(m.AppendMarshal(nil))...)
}

// alive pings the C node over DERP and waits for its pong, skipping its other disco.
func (p derpPeer) alive(after string) error {
	txid := stun.NewTxID()
	if err := p.client.Send(p.c, p.seal(&disco.Ping{TxID: txid, NodeKey: p.node})); err != nil {
		return err
	}
	deadline := time.After(5 * time.Second)
	for {
		select {
		case pkt := <-p.packets:
			if checkPong(pkt, p.c, p.cDisco, p.shared, txid, p.cSrc) == nil {
				return nil
			}
		case <-deadline:
			return fmt.Errorf("no pong over DERP after %s", after)
		}
	}
}

func magicRelayDERPCheck(p derpPeer, cUDP *net.UDPAddr) error {
	for _, region := range []uint16{999, 1} {
		via := &disco.CallMeMaybeVia{UDPRelayEndpoint: disco.UDPRelayEndpoint{
			ServerDisco: key.NewDisco().Public(), ClientDisco: [2]key.DiscoPublic{p.disco, p.cDisco},
			LamportID: 1, VNI: 7, BindLifetime: 30 * time.Second, SteadyStateLifetime: 5 * time.Minute,
			AddrPorts: []netip.AddrPort{netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, region)},
		}}
		if err := p.client.Send(p.c, p.seal(via)); err != nil {
			return err
		}
		if err := p.alive(fmt.Sprintf("a CallMeMaybeVia naming %v", via.AddrPorts[0])); err != nil {
			return err
		}
	}
	from := netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1)
	u, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(from))
	if err != nil {
		return err
	}
	defer u.Close()
	ping := p.seal(&disco.Ping{TxID: stun.NewTxID(), NodeKey: p.node})
	if _, err := u.WriteToUDP(ping, cUDP); err != nil {
		return err
	}
	return p.alive(fmt.Sprintf("a UDP ping from %v", from))
}
