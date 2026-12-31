// exit-node-mullvad: node0 uses a WireGuard-only exit node, as Mullvad's are:
// a plain wireguard-go device in the runner's namespace, without disco or
// DERP, that control tells node0 to reach from a masquerade address. The
// device answers pings to the "internet" and reports the source it saw.

package scenario

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun/tuntest"
	"tailscale.com/net/packet"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "exit-node-mullvad", nodes: 1, run: bodyRun(withAddresses(exitNodeMullvad))})
}

const (
	mullvadIP    = "100.64.90.1"
	masqueradeIP = "10.64.0.5"
	internetDst  = "198.51.100.7"
)

// wgOnlyExit is the WireGuard-only exit node: its device, and the sources of
// the echo requests it answered.
type wgOnlyExit struct {
	dev     *device.Device
	tun     *tuntest.ChannelTUN
	port    int
	sources chan string
}

func newWGOnlyExit(priv key.NodePrivate) (*wgOnlyExit, error) {
	w := &wgOnlyExit{tun: tuntest.NewChannelTUN(), sources: make(chan string, 16)}
	w.dev = device.NewDevice(w.tun.TUN(), conn.NewStdNetBind(), device.NewLogger(device.LogLevelError, "wgonly: "))
	if err := w.dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\n", priv.UntypedHexString())); err != nil {
		w.dev.Close()
		return nil, err
	}
	if err := w.dev.Up(); err != nil {
		w.dev.Close()
		return nil, err
	}
	state, err := w.dev.IpcGet()
	if err == nil {
		for _, line := range strings.Split(state, "\n") {
			if v, ok := strings.CutPrefix(line, "listen_port="); ok {
				w.port, err = strconv.Atoi(v)
			}
		}
	}
	if err != nil || w.port == 0 {
		w.dev.Close()
		return nil, fmt.Errorf("wireguard-only exit has no listen port: %v", err)
	}
	go w.answer()
	return w, nil
}

// answer echoes every ICMP echo request, as the internet behind the exit would.
func (w *wgOnlyExit) answer() {
	for ip := range w.tun.Inbound {
		var p packet.Parsed
		p.Decode(ip)
		if !p.IsEchoRequest() || p.IPVersion != 4 {
			continue
		}
		select {
		case w.sources <- p.Src.Addr().String():
		default:
		}
		h := p.ICMP4Header()
		h.ToResponse()
		w.tun.Outbound <- packet.Generate(&h, p.Transport()[4:])
	}
}

func exitNodeMullvad(r scenarioRun) error {
	a := r.nodes[0]
	aKey, err := a.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	wPriv := key.NewNode()
	w, err := newWGOnlyExit(wPriv)
	if err != nil {
		return err
	}
	defer w.dev.Close()
	// The pinned wireguard-go fork leaves roaming to its bind, so the device
	// learns node0's endpoint from control, not from the handshake.
	var endpoint netip.AddrPort
	for _, ep := range r.t.control.Node(aKey).Endpoints {
		if ep.Addr() == netip.MustParseAddr(nodeLANIP(a.index)) {
			endpoint = ep
		}
	}
	if !endpoint.IsValid() {
		return fail("node0 reported no endpoint on the bridge")
	}
	if err := w.dev.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=%s\nallowed_ip=%s/32\n", aKey.UntypedHexString(), endpoint, masqueradeIP)); err != nil {
		return err
	}
	addr := netip.MustParsePrefix(mullvadIP + "/32")
	r.t.control.UpdateNode(&tailcfg.Node{
		ID: 9000, StableID: "wgonly-exit", Name: "se-sto-wg-001.mullvad.ts.net.", Key: wPriv.Public(),
		IsWireGuardOnly: true, MachineAuthorized: true,
		Endpoints:  []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr(bridgeIP), uint16(w.port))},
		Addresses:  []netip.Prefix{addr},
		AllowedIPs: []netip.Prefix{addr, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
		Hostinfo:   (&tailcfg.Hostinfo{Hostname: "se-sto-wg-001", OS: "linux"}).View(),
	})
	r.t.control.SetMasqueradeAddresses([]testcontrol.MasqueradePair{
		{Node: aKey, Peer: wPriv.Public(), NodeMasqueradesAs: netip.MustParseAddr(masqueradeIP)}})
	waitCtx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	if err := sys.WaitFor(waitCtx, func() (bool, error) {
		body, err := a.localAPI(waitCtx, localAPIStatusPath)
		return err == nil && strings.Contains(body, `"ExitNodeOption": true`), err
	}); err != nil {
		return fail("node0 never saw the WireGuard-only exit node: %v", err)
	}
	for _, args := range [][]string{{"status"}, {"exit-node", "list"}} {
		if err := observeStable(r, a, "offered", args...); err != nil {
			return err
		}
	}
	if _, _, err := r.observe(a, a.upArgs(r.t.url, 20*time.Second, "--exit-node="+mullvadIP)...); err != nil {
		return err
	}
	if err := waitRoutes(r, a, "exit", func(r string) bool { return strings.Contains(r, "default dev") }); err != nil {
		return err
	}
	kernelPing(r, a, internetDst, "internet")
	select {
	case src := <-w.sources:
		r.record("exit.saw-source", src)
	default:
		r.record("exit.saw-source", "none")
	}
	for _, args := range [][]string{{"status", "--json"}, {"status"}, {"exit-node", "list"}} {
		if err := observeStable(r, a, "selected", args...); err != nil {
			return err
		}
	}
	return nil
}
