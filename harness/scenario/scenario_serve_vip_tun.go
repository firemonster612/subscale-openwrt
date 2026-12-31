// Compare peer packets delivered to a host application when a service uses TUN mode.

package scenario

import (
	"context"
	"net/netip"
	"time"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "serve-vip-tun", nodes: 2, setup: vipSetup, run: bodyRun(serveVIPTun)})
}

func serveVIPTun(r scenarioRun) error {
	if err := routeToVIPs(r); err != nil {
		return err
	}
	s := newServeClient(r, r.nodes[1])
	defer s.client.transport.CloseIdleConnections()
	if _, _, err := s.expect(r.ctx, "POST", `{"Services":{"svc:db":{"Tun":true}}}`, "", 200); err != nil {
		return err
	}
	if err := serveCLICommand(r.ctx, s, []string{"serve", "advertise", "svc:db"}); err != nil {
		return err
	}
	if err := recordCLI(r, r.nodes[1], "serve", "status"); err != nil {
		return err
	}
	for _, ip := range vipAddrs {
		if err := probeVIPTun(r, ip); err != nil {
			return err
		}
	}
	return nil
}

func probeVIPTun(r scenarioRun, ip string) error {
	a, b := r.nodes[0], r.nodes[1]
	addr := netip.MustParseAddr(ip)
	prefix := netip.PrefixFrom(addr, addr.BitLen()).String()
	if out, err := sys.InNetns(r.ctx, b.netns(), "ip", "address", "add", prefix, "dev", "lo").CombinedOutput(); err != nil {
		return fail("assign TUN service address %s: %v %s", prefix, err, out)
	}
	backend := sys.InNetns(r.ctx, b.netns(), "python3", "-u", "-c", serveVIPTunBackend, ip)
	_, _, stop, err := startReady(backend)
	if err != nil {
		return err
	}
	defer stop()
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	var out []byte
	if err := sys.WaitFor(ctx, func() (bool, error) {
		current, err := sys.InNetns(ctx, a.netns(), "python3", "-c", serveVIPTunProbe, ip).CombinedOutput()
		if len(current) > 0 {
			out = current
		}
		return err == nil, nil
	}); err != nil {
		return fail("VIP TUN traffic to %s: %v %s", ip, err, out)
	}
	r.record("vip.tun", ip+" TCP and UDP delivered to host sockets")
	return nil
}

const serveVIPTunBackend = `
import select, socket, sys
ip = sys.argv[1]
family = socket.AF_INET6 if ':' in ip else socket.AF_INET
with socket.create_server((ip, 4210), family=family) as tcp, socket.socket(family, socket.SOCK_DGRAM) as udp:
    udp.bind((ip, 4210))
    print('ready', flush=True)
    while True:
        ready, _, _ = select.select([tcp, udp], [], [])
        if tcp in ready:
            conn, _ = tcp.accept()
            with conn:
                conn.settimeout(1)
                conn.sendall(conn.recv(32))
        if udp in ready:
            data, peer = udp.recvfrom(32)
            udp.sendto(data, peer)
`

const serveVIPTunProbe = `
import socket, sys
ip = sys.argv[1]
family = socket.AF_INET6 if ':' in ip else socket.AF_INET
with socket.create_connection((ip, 4210), timeout=1) as tcp:
    tcp.sendall(b'tun tcp')
    with tcp.makefile('rb') as stream:
        assert stream.read(7) == b'tun tcp'
with socket.socket(family, socket.SOCK_DGRAM) as udp:
    udp.settimeout(1)
    udp.connect((ip, 4210))
    udp.send(b'tun udp')
    assert udp.recv(32) == b'tun udp'
`
