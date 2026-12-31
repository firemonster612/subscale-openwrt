// Compare userspace UDP forwarding and subnet echo with the reference.

package scenario

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"subscale/harness/command"
	"subscale/harness/sys"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	userspaceViaSubnet = "fd7a:115c:a1e0:b1a:0:2a:a7b:0/120"
	userspaceViaHost   = "fd7a:115c:a1e0:b1a:0:2a:a7b:2"
	udpForwardLarge    = 1279
)

func init() {
	command.RegisterInternal("us-udp-server", udpForwardServer)
	command.RegisterInternal("us-udp-client", udpForwardClient)
}

func udpForwardServer(ctx context.Context, args []string) error {
	if len(args) < 2 || len(args) > 3 {
		return fmt.Errorf("usage: us-udp-server ADDRESS [echo|dns|whois:SOCKET]")
	}
	mode := "echo"
	if len(args) == 3 {
		mode = args[2]
	}
	if mode != "echo" && mode != "dns" && !strings.HasPrefix(mode, "whois:") {
		return fmt.Errorf("unknown mode %q; expected echo, dns, whois:SOCKET", mode)
	}
	c, err := net.ListenPacket("udp", args[1])
	if err != nil {
		return err
	}
	defer c.Close()
	fmt.Println(c.LocalAddr())
	var data [1280]byte
	for {
		n, peer, err := c.ReadFrom(data[:])
		if err != nil {
			return err
		}
		reply := data[:n]
		if string(reply) == "port" {
			reply = []byte(strconv.Itoa(peer.(*net.UDPAddr).Port))
		} else if mode == "echo" && string(reply) == "large" {
			reply = []byte(strings.Repeat("b", udpForwardLarge))
		} else if mode == "dns" {
			reply, err = userspaceDNSReply(reply)
			if err != nil {
				return err
			}
			if reply == nil {
				continue
			}
		} else if strings.HasPrefix(mode, "whois:") {
			identity, err := forwardIdentity(ctx, strings.TrimPrefix(mode, "whois:"), "udp", peer.String())
			if err != nil {
				return err
			}
			reply = append([]byte(identity+"\n"), reply...)
		}
		if _, err := c.WriteTo(reply, peer); err != nil {
			return err
		}
	}
}

func userspaceDNSReply(query []byte) ([]byte, error) {
	var msg dnsmessage.Message
	if msg.Unpack(query) != nil || len(msg.Questions) != 1 {
		return nil, nil
	}
	msg.Response, msg.RecursionAvailable = true, true
	msg.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30},
		Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}},
	}}
	return msg.Pack()
}

func udpForwardListen(ctx context.Context, ns, address, mode string) (string, func(), error) {
	self, err := sys.HarnessBinary()
	if err != nil {
		return "", nil, err
	}
	cmd := sys.InNetns(ctx, ns, self, "us-udp-server", address, mode)
	bound, _, cleanup, err := startReady(cmd)
	if err != nil {
		return "", nil, err
	}
	return strings.TrimSpace(bound), cleanup, nil
}

func userspaceExitUDP(r scenarioRun, ns string, a, b *node) error {
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	echo, closeEcho, err := udpForwardListen(r.ctx, ns, net.JoinHostPort(internetIP, "0"), "echo")
	if err != nil {
		return err
	}
	defer closeEcho()
	dns, closeDNS, err := udpForwardListen(r.ctx, ns, net.JoinHostPort(internetIP, "53"), "dns")
	if err != nil {
		return err
	}
	defer closeDNS()
	out, err := sys.InNetns(r.ctx, a.netns(), self, "us-udp-lifetime", echo, dns, b.netns(), b.impl.daemon.String()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("UDP lifetime: %v %s", err, out)
	}
	r.record("udp.lifecycle", "64 flows, cap, DNS expiry at 30s, UDP expiry at 2m passed")
	out, err = sys.InNetns(r.ctx, a.netns(), "dig", "@"+internetIP, "external.test", "A", "+short", "+tries=1", "+time=3").CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "192.0.2.7" {
		return fmt.Errorf("exit DNS: %v %s", err, out)
	}
	r.record("exit.dns", "192.0.2.7")
	return userspaceLocalUDP(r, a, b)
}

func userspaceLocalUDP(r scenarioRun, a, b *node) error {
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	address, cleanup, err := udpForwardListen(r.ctx, b.netns(), "127.0.0.1:0", "whois:"+b.socket())
	if err != nil {
		return err
	}
	defer cleanup()
	_, port, _ := net.SplitHostPort(address)
	sa, err := a.status(r.ctx)
	if err != nil {
		return err
	}
	sb, err := b.status(r.ctx)
	if err != nil {
		return err
	}
	for _, ip := range sb.Self.TailscaleIPs {
		out, err := sys.InNetns(r.ctx, a.netns(), self, "us-udp-client", net.JoinHostPort(ip, port), "1", sa.Self.TailscaleIPs[0]).CombinedOutput()
		if err != nil {
			return fmt.Errorf("local UDP whois %s: %v %s", ip, err, out)
		}
	}
	r.record("udp.whois", "IPv4 and IPv6 identities passed")
	return nil
}

func udpForwardClient(ctx context.Context, args []string) error {
	count, err := strconv.Atoi(args[2])
	if err != nil {
		return err
	}
	payload := strings.Repeat("b7", 500)
	want := payload
	if len(args) > 3 {
		if args[3] == "large" {
			payload = "large"
			want = strings.Repeat("b", udpForwardLarge)
		} else {
			want = args[3] + "\n" + payload
		}
	}
	var sockets []net.Conn
	defer func() {
		for _, c := range sockets {
			c.Close()
		}
	}()
	for range count {
		c, err := (&net.Dialer{}).DialContext(ctx, "udp", args[1])
		if err != nil {
			return err
		}
		sockets = append(sockets, c)
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte(payload)); err != nil {
			return err
		}
		var data [1280]byte
		n, err := c.Read(data[:])
		if err != nil || string(data[:n]) != want {
			return fmt.Errorf("UDP echo: %v", err)
		}
	}
	return nil
}

func userspaceSubnetUDP(r scenarioRun, hostNS string, a *node) error {
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	for _, host := range []string{"10.123.0.2", "2001:db8:123::2", internetIP} {
		cmd := sys.InNetns(r.ctx, hostNS, self, "us-udp-server", net.JoinHostPort(host, "0"))
		address, _, stop, err := startReady(cmd)
		if err != nil {
			return err
		}
		out, err := sys.InNetns(r.ctx, a.netns(), self, "us-udp-client", strings.TrimSpace(address), "16").CombinedOutput()
		stop()
		if err != nil {
			return fmt.Errorf("UDP %s: %v %s", host, err, out)
		}
		r.record(host+".udp", "16 concurrent flows echoed")
		if out, err := sys.InNetns(r.ctx, a.netns(), "ping", "-c", "1", "-W", "4", host).CombinedOutput(); err != nil {
			return fmt.Errorf("subnet ping %s: %v %s", host, err, out)
		}
		r.record(host+".icmp", "echo passed")
	}
	if err := sys.InNetns(r.ctx, a.netns(), "ping", "-c", "1", "-W", "4", "10.123.0.99").Run(); err == nil {
		return fmt.Errorf("unreachable subnet host answered echo")
	}
	r.record("unreachable.icmp", "no echo")
	if err := userspaceViaUDP(r, hostNS, a); err != nil {
		return err
	}
	return userspaceSubnetPingHeaders(r, a)
}

func userspaceViaUDP(r scenarioRun, hostNS string, client *node) error {
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	address, stop, err := udpForwardListen(r.ctx, hostNS, "10.123.0.2:0", "echo")
	if err != nil {
		return err
	}
	defer stop()
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	via := net.JoinHostPort(userspaceViaHost, port)
	for _, args := range [][]string{{"1"}, {"1", "large"}} {
		out, err := sys.InNetns(r.ctx, client.netns(), append([]string{self, "us-udp-client", via}, args...)...).CombinedOutput()
		if err != nil {
			return fail("4via6 UDP reply %v: %v %s", args, err, out)
		}
	}
	r.record("4via6.udp", "IPv6 to IPv4 echo and 1279-byte reply passed")
	return nil
}
