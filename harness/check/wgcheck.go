// WireGuard UDP interoperability with the pinned device and its channel TUN.

package check

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun/tuntest"
	"golang.org/x/crypto/curve25519"

	"subscale/harness/sys"
)

type wgProxy struct {
	socket      *net.UDPConn
	mu          sync.Mutex
	c, goAddr   *net.UDPAddr
	initiations [2]int
	transport   [2]int
	last        [2][]byte
}

func (p *wgProxy) run() {
	buf := make([]byte, 2048)
	for {
		n, from, err := p.socket.ReadFromUDP(buf)
		if err != nil {
			return
		}
		p.mu.Lock()
		dir, to := 0, p.goAddr
		if p.goAddr != nil && from.Port == p.goAddr.Port {
			dir, to = 1, p.c
		}
		if n >= 4 {
			typ := binary.LittleEndian.Uint32(buf)
			if typ == 1 {
				p.initiations[dir]++
			}
			if typ <= 3 {
				p.last[dir] = append(p.last[dir][:0], buf[:n]...)
			}
			if to != nil && typ == 4 && n >= 32 {
				p.transport[dir]++
				// A forged high counter must not move the replay window. Follow
				// it with the authentic packet, then an exact replay.
				bad := append([]byte(nil), buf[:n]...)
				bad[15] ^= 0x40
				bad[n-1] ^= 1
				p.socket.WriteToUDP(bad, to)
				p.socket.WriteToUDP(buf[:n], to)
			}
		}
		if to != nil {
			p.socket.WriteToUDP(buf[:n], to)
		}
		p.mu.Unlock()
	}
}

func wgPacket(n int, id uint32, flag byte) []byte {
	b := make([]byte, n)
	b[0], b[8], b[9], b[20] = 0x45, 64, 1, flag
	binary.BigEndian.PutUint16(b[2:], uint16(n))
	copy(b[12:], []byte{100, 64, 0, 2, 100, 64, 0, 1})
	if flag == 0 || flag == 3 {
		b[15], b[19] = 1, 2
	}
	binary.LittleEndian.PutUint32(b[24:], id)
	r := id + 1
	for i := 28; i < n; i++ {
		r = r*1664525 + 1013904223
		b[i] = byte(r >> 24)
	}
	return b
}

func wgDevice(priv, pub []byte, endpoint string) (*device.Device, *tuntest.ChannelTUN, int, error) {
	t := tuntest.NewChannelTUN()
	d := device.NewDevice(t.TUN(), conn.NewStdNetBind(), device.NewLogger(device.LogLevelError, "wgcheck: "))
	config := fmt.Sprintf("private_key=%x\nlisten_port=0\npublic_key=%x\nendpoint=%s\nallowed_ip=100.64.0.2/32\n", priv, pub, endpoint)
	if err := d.IpcSet(config); err != nil {
		d.Close()
		return nil, nil, 0, err
	}
	if err := d.Up(); err != nil {
		d.Close()
		return nil, nil, 0, err
	}
	state, err := d.IpcGet()
	if err != nil {
		d.Close()
		return nil, nil, 0, err
	}
	for _, line := range strings.Split(state, "\n") {
		if value, ok := strings.CutPrefix(line, "listen_port="); ok {
			port, err := strconv.Atoi(value)
			if err == nil && port != 0 {
				return d, t, port, nil
			}
		}
	}
	d.Close()
	return nil, nil, 0, fmt.Errorf("missing listen port: %s", state)
}

func wgcheck(ctx context.Context, adapter wgAdapter) (result error) {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	cPriv, goPriv := fixedKey(1), fixedKey(65)
	cPub, goPub := make([]byte, 32), make([]byte, 32)
	curve25519.ScalarBaseMult((*[32]byte)(cPub), &cPriv)
	curve25519.ScalarBaseMult((*[32]byte)(goPub), &goPriv)
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer sock.Close()
	proxy := &wgProxy{socket: sock}
	defer func() {
		if result != nil {
			proxy.mu.Lock()
			defer proxy.mu.Unlock()
			fmt.Fprintf(os.Stderr, "last C handshake=%x\nlast Go handshake=%x\n", proxy.last[0], proxy.last[1])
		}
	}()
	argv := []string{strconv.Itoa(sock.LocalAddr().(*net.UDPAddr).Port), hex.EncodeToString(cPriv[:]), hex.EncodeToString(goPub)}
	p, err := startProbe(ctx, probeSpec{name: "c adapter", cmd: adapter.command(ctx, argv), quit: "Q\n"})
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, p.stop()) }()
	ready, err := p.line(ctx)
	if err != nil {
		return err
	}
	var cPort int
	if _, err := fmt.Sscanf(ready, "READY %d", &cPort); err != nil {
		return fmt.Errorf("adapter readiness: %q", ready)
	}
	proxy.c = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cPort}
	var d *device.Device
	var t *tuntest.ChannelTUN
	startDevice := func() error {
		var port int
		d, t, port, err = wgDevice(goPriv[:], cPub, sock.LocalAddr().String())
		if err != nil {
			return err
		}
		proxy.mu.Lock()
		proxy.goAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
		proxy.mu.Unlock()
		return nil
	}
	if err := startDevice(); err != nil {
		return err
	}
	defer func() {
		if d != nil {
			d.Close()
		}
	}()
	go proxy.run()
	start := time.Now()
	var elapsed time.Duration
	if err := checkWGFromC(ctx, p, t); err != nil {
		return err
	}
	elapsed += time.Since(start)
	// Restart only Go, preserving C's current session. Go must initiate a new
	// handshake and C must rotate its keys before accepting the new traffic.
	d.Close()
	d = nil
	if err := startDevice(); err != nil {
		return err
	}
	start = time.Now()
	if err := checkWGFromGo(ctx, t); err != nil {
		return err
	}
	elapsed += time.Since(start)
	if err := checkWGReplayDrops(ctx, t, p); err != nil {
		return err
	}
	proxy.mu.Lock()
	initiations, transport := proxy.initiations, proxy.transport
	proxy.mu.Unlock()
	if initiations[0] == 0 || initiations[1] == 0 || transport[0] < 2000 || transport[1] < 2000 {
		return fmt.Errorf("missing traffic: initiations=%v transport=%v", initiations, transport)
	}
	if err := p.stop(); err != nil {
		return err
	}
	fmt.Printf(
		"PASS wgcheck %s: both handshake directions, 1000 random-sized packets each way, Go restart, replay/tamper drops; %.0f packets/sec; %s\n",
		adapter.label,
		4000/elapsed.Seconds(),
		ready,
	)
	return nil
}

func checkWGReplayDrops(ctx context.Context, t *tuntest.ChannelTUN, p *probe) error {
	// Detect extra deliveries from replays after both last expected packets.
	select {
	case extra := <-t.Inbound:
		return fmt.Errorf("unexpected TUN packet %x", extra)
	case <-time.After(100 * time.Millisecond):
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := p.send("COUNT\n"); err != nil {
		return err
	}
	count, err := p.line(ctx)
	if err != nil {
		return err
	}
	if count != "COUNT 2000" {
		return fmt.Errorf("c replay/tamper deliveries: %q", count)
	}
	return nil
}

func checkWGFromC(ctx context.Context, p *probe, t *tuntest.ChannelTUN) error {
	// C initiates; Go authenticates 1000 independently generated C packets.
	for i := uint32(0); i < 1000; i++ {
		n := 28 + int((i*7919+1252)%1253)
		if err := p.send(fmt.Sprintf("S %d %d\n", n, i)); err != nil {
			return err
		}
		if err := receiveWGPacket(ctx, t, wgPacket(n, i, 2)); err != nil {
			return fmt.Errorf("c -> Go packet %d: %w", i, err)
		}
		if err := sendWGPacket(ctx, t, wgPacket(n, i, 3)); err != nil {
			return err
		}
		got, err := p.line(ctx)
		if err != nil {
			return err
		}
		if want := fmt.Sprintf("D %d %d", i, n); got != want {
			return fmt.Errorf("c acknowledgment %q want %q", got, want)
		}
	}
	return nil
}

func checkWGFromGo(ctx context.Context, t *tuntest.ChannelTUN) error {
	for i := uint32(0); i < 1000; i++ {
		n := 28 + int((i*3571+1252)%1253)
		if err := sendWGPacket(ctx, t, wgPacket(n, i, 0)); err != nil {
			return err
		}
		if err := receiveWGPacket(ctx, t, wgPacket(n, i, 1)); err != nil {
			return fmt.Errorf("go -> C packet %d: %w", i, err)
		}
	}
	return nil
}

func receiveWGPacket(ctx context.Context, t *tuntest.ChannelTUN, want []byte) error {
	select {
	case got := <-t.Inbound:
		if !bytes.Equal(got, want) {
			return fmt.Errorf("TUN mismatch: got %x want %x", got, want)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func sendWGPacket(ctx context.Context, t *tuntest.ChannelTUN, pkt []byte) error {
	select {
	case t.Outbound <- pkt:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// wgAdapter is the build of the C adapter wgcheck runs: native, or a target's build under qemu.
type wgAdapter struct {
	label   string
	command func(ctx context.Context, argv []string) *exec.Cmd
}

var (
	wgNative = wgAdapter{"native", func(ctx context.Context, argv []string) *exec.Cmd {
		return exec.CommandContext(ctx, sys.NativeBinary("wgcheck"), argv...)
	}}
	wgQemuARM = wgAdapter{"qemu-arm", func(ctx context.Context, argv []string) *exec.Cmd {
		return exec.CommandContext(ctx, "qemu-arm", append([]string{sys.TargetBinary("armhf-musl", "wgcheck")}, argv...)...)
	}}
	wgQemuAarch64 = wgAdapter{"qemu-aarch64", func(ctx context.Context, argv []string) *exec.Cmd {
		qemu := []string{"-L", sys.SDKSysroot, sys.TargetBinary("sos-aarch64", "wgcheck")}
		return exec.CommandContext(ctx, "qemu-aarch64", append(qemu, argv...)...)
	}}
)

func init() {
	registerModes("wgcheck", modes{
		"":         func(ctx context.Context) error { return wgcheck(ctx, wgNative) },
		"-arm":     func(ctx context.Context) error { return wgcheck(ctx, wgQemuARM) },
		"-aarch64": func(ctx context.Context) error { return wgcheck(ctx, wgQemuAarch64) },
	})
}
