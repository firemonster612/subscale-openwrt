// Check the real engine against a WireGuard-only peer (unit_wgonly) with a Go wireguard-go device.

package check

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun/tuntest"
	"tailscale.com/net/packet"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"subscale/harness/sys"
)

type wgICMPMode bool

const (
	wgWithICMP    wgICMPMode = false
	wgWithoutICMP wgICMPMode = true
)

// Drive the real engine with a netmap containing a plain wireguard-go peer.
// Its channel TUN observes decrypted requests and supplies real echo replies.
func wireGuardOnlyCheck(parent context.Context) error {
	for _, noICMP := range []wgICMPMode{wgWithICMP, wgWithoutICMP} {
		if err := wireGuardOnlyRun(parent, noICMP); err != nil {
			return fmt.Errorf("WireGuard-only, noICMP=%t: %w", noICMP, err)
		}
	}
	return nil
}

func wireGuardOnlyRun(parent context.Context, noICMP wgICMPMode) (result error) {
	ctx, cancel := context.WithTimeout(parent, 35*time.Second)
	defer cancel()
	cPriv, goPriv := key.NewNode(), key.NewNode()
	cPub := cPriv.Public().AppendTo(nil)
	goRaw := goPriv.Raw32()
	d, tun, port, err := wgDevice(goRaw[:], cPub[:], "127.0.0.1:1")
	if err != nil {
		return err
	}
	defer d.Close()
	dir, err := os.MkdirTemp("", "wgonly")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	mapFile := filepath.Join(dir, "map.json")
	peer := &tailcfg.Node{ID: 2, Key: goPriv.Public(), IsWireGuardOnly: true,
		Addresses:  []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")},
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}}
	writeMap := func(endpoints ...string) error {
		peer.Endpoints = nil
		for _, endpoint := range endpoints {
			peer.Endpoints = append(peer.Endpoints, netip.MustParseAddrPort(endpoint))
		}
		b, err := json.Marshal(&tailcfg.MapResponse{
			Node:  &tailcfg.Node{ID: 1, Key: cPriv.Public(), Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}},
			Peers: []*tailcfg.Node{peer}, PacketFilter: tailcfg.FilterAllowAll,
		})
		if err != nil {
			return err
		}
		return os.WriteFile(mapFile, b, 0o600)
	}
	if err := writeMap(fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
		return err
	}
	priv := cPriv.Raw32()
	cmd := exec.CommandContext(ctx, sys.NativeBinary("unit_wgonly"), mapFile, hex.EncodeToString(priv[:]))
	if noICMP == wgWithoutICMP {
		cmd = exec.CommandContext(ctx, "setpriv", append([]string{"--bounding-set=-net_raw"}, cmd.Args...)...)
	}
	p, err := startProbe(ctx, probeSpec{name: "WireGuard-only engine", cmd: cmd, quit: "q", memory: memoryReported})
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, p.stop()) }()
	portLine, err := p.next(ctx, "port ")
	if err != nil {
		return err
	}
	cPort, err := strconv.Atoi(portLine)
	if err != nil {
		return err
	}
	// The pinned wireguard-go fork delegates roaming to its bind. Configure
	// its standard UDP bind with the engine's actual socket before initiating.
	if err := d.IpcSet(fmt.Sprintf("public_key=%x\nendpoint=127.0.0.1:%d\n", cPub, cPort)); err != nil {
		return err
	}
	if err := wgOnlyPing(ctx, p, tun); err != nil {
		return err
	}
	newPort, err := moveWGOnlyEndpoint(d, port)
	if err != nil {
		return err
	}
	other := "192.0.2.1:1" // ICMP must favor the responding address over this black hole.
	if noICMP == wgWithoutICMP {
		// Both families reach the peer. With raw sockets forbidden, random
		// selection must still work and responses must confirm the UDP path.
		other = fmt.Sprintf("[::1]:%d", newPort)
	}
	if err := writeMap(other, fmt.Sprintf("127.0.0.1:%d", newPort)); err != nil {
		return err
	}
	if err := p.send("r"); err != nil {
		return err
	}
	if err := p.expect(ctx, "configured"); err != nil {
		return err
	}
	// A transport packet sent to an unmeasured address may be lost. Repeated
	// requests let the one-second selection and asynchronous ICMP probe run.
	for attempt := 0; attempt < 8; attempt++ {
		if err := wgOnlyPing(ctx, p, tun); err == nil {
			fmt.Printf("magiccheck: plain WireGuard peer: round trip before and after endpoint change, multiple candidates, noICMP=%t\n", noICMP)
			return nil
		} else if !errors.Is(err, errWGOnlyPingTimeout) {
			return err
		}
	}
	return errors.New("WireGuard-only endpoint did not recover")
}

func moveWGOnlyEndpoint(d *device.Device, port int) (int, error) {
	// Move the same device to a new UDP socket, retaining its WireGuard keys.
	if err := d.IpcSet("listen_port=0\n"); err != nil {
		return 0, err
	}
	state, err := d.IpcGet()
	if err != nil {
		return 0, err
	}
	var newPort int
	for _, line := range strings.Split(state, "\n") {
		fmt.Sscanf(line, "listen_port=%d", &newPort)
	}
	if newPort == 0 || newPort == port {
		return 0, fmt.Errorf("plain WireGuard endpoint did not change: %d -> %d", port, newPort)
	}
	return newPort, nil
}

// wgOnlyPing asks the engine to ping the peer and answers the echo request if it
// arrives. errWGOnlyPingTimeout reports that the engine's own timer expired.
func wgOnlyPing(ctx context.Context, p *probe, tun *tuntest.ChannelTUN) error {
	if err := p.send("p"); err != nil {
		return err
	}
	select {
	case ip := <-tun.Inbound:
		if err := wgOnlyEchoReply(ctx, tun, ip); err != nil {
			return err
		}
		line, err := p.line(ctx)
		if err != nil {
			return err
		}
		return wgOnlyPingResult(line)
	case line, ok := <-p.lines:
		if !ok {
			return errors.New("WireGuard-only engine exited")
		}
		return wgOnlyPingResult(line)
	case <-ctx.Done():
		return fmt.Errorf("no packet at plain WireGuard peer: %w", ctx.Err())
	}
}

// errWGOnlyPingTimeout is unit_wgonly's "ping timeout": its ping got no reply in time.
var errWGOnlyPingTimeout = errors.New("WireGuard-only engine ping timeout")

func wgOnlyPingResult(line string) error {
	switch line {
	case "ping ok":
		return nil
	case "ping timeout":
		return errWGOnlyPingTimeout
	}
	return fmt.Errorf("WireGuard-only engine output %q, want \"ping ok\"", line)
}

// wgOnlyEchoReply checks that ip is the engine's echo request and answers it.
func wgOnlyEchoReply(ctx context.Context, tun *tuntest.ChannelTUN, ip []byte) error {
	var parsed packet.Parsed
	parsed.Decode(ip)
	if !parsed.IsEchoRequest() || parsed.Src.Addr().String() != "100.64.0.2" || parsed.Dst.Addr().String() != "100.64.0.1" {
		return fmt.Errorf("plain WireGuard peer received unexpected packet %x", ip)
	}
	h := parsed.ICMP4Header()
	h.ToResponse()
	select {
	case tun.Outbound <- packet.Generate(&h, parsed.Transport()[4:]):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
