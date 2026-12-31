// Resolve names through UDP and TCP tailnet resolvers in userspace mode.

package scenario

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"

	"subscale/harness/command"
	"subscale/harness/sys"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/types/dnstype"
)

const (
	userspaceDNSPort         = "1053"
	userspaceDNSTCPPort      = "1054"
	userspaceDNSTCPRetryPort = "1055"
)

func init() {
	register(scenarioDef{name: "us-dns-peer", nodes: 2, userspace: []int{1}, acceptDNS: true,
		prepareNode: prepareProxyNode, setup: userspaceDNSSetup, run: bodyRun(userspaceDNSPeer)})
	command.RegisterInternal("us-dns-tcp-server", userspaceDNSTCP)
}

func userspaceDNSSetup(r *scenarioRun) error {
	if err := r.t.magicDNSConfig(); err != nil {
		return err
	}
	r.t.control.DNSConfig.Routes["peer-dns.test"] = []*dnstype.Resolver{
		{Addr: net.JoinHostPort("100.64.0.1", userspaceDNSPort)},
	}
	r.t.control.DNSConfig.Routes["tcp.peer-dns.test"] = []*dnstype.Resolver{
		{Addr: net.JoinHostPort("100.64.0.1", userspaceDNSTCPPort)},
	}
	r.t.control.DNSConfig.Routes["truncated.peer-dns.test"] = []*dnstype.Resolver{
		{Addr: net.JoinHostPort("100.64.0.1", userspaceDNSTCPRetryPort)},
	}
	return nil
}

func userspaceDNSPeer(r scenarioRun) error {
	client, server := r.nodes[1], r.nodes[0]
	_, stop, err := udpForwardListen(r.ctx, server.netns(), "0.0.0.0:"+userspaceDNSPort, "dns")
	if err != nil {
		return err
	}
	defer stop()
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	for _, port := range []string{userspaceDNSTCPPort, userspaceDNSTCPRetryPort} {
		_, _, stopTCP, err := startReady(sys.InNetns(r.ctx, server.netns(), self, "us-dns-tcp-server", port))
		if err != nil {
			return err
		}
		defer stopTCP()
	}
	if err := sys.IP(r.ctx, "-n", client.netns(), "route", "add", "unreachable", "100.64.0.0/10"); err != nil {
		return err
	}
	for _, name := range []string{"answer.peer-dns.test", "tcp.peer-dns.test", "truncated.peer-dns.test"} {
		out, stderr, code, err := client.cli(r.ctx, "dns", "query", name, "A")
		if err != nil || code != 0 || !strings.Contains(out, "192.0.2.7") {
			return fmt.Errorf("userspace DNS query for %s: %d %s %s: %v", name, code, out, stderr, err)
		}
		r.record("dns."+name, "192.0.2.7")
	}
	return nil
}

func userspaceDNSTCP(_ context.Context, args []string) error {
	address := "0.0.0.0:" + args[1]
	ln, err := net.Listen("tcp4", address)
	if err != nil {
		return err
	}
	defer ln.Close()
	if args[1] == userspaceDNSTCPRetryPort {
		udp, err := net.ListenPacket("udp4", address)
		if err != nil {
			return err
		}
		defer udp.Close()
		fmt.Println(ln.Addr())
		if err := userspaceDNSTruncate(udp); err != nil {
			return err
		}
	} else {
		fmt.Println(ln.Addr())
	}
	return userspaceDNSTCPReply(ln)
}

func userspaceDNSTruncate(udp net.PacketConn) error {
	var data [1280]byte
	n, peer, err := udp.ReadFrom(data[:])
	if err != nil {
		return err
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(data[:n]); err != nil {
		return err
	}
	reply.Response, reply.Truncated = true, true
	packet, err := reply.Pack()
	if err != nil {
		return err
	}
	_, err = udp.WriteTo(packet, peer)
	return err
}

func userspaceDNSTCPReply(ln net.Listener) error {
	c, err := ln.Accept()
	if err != nil {
		return err
	}
	defer c.Close()
	var frame [1280]byte
	if _, err := io.ReadFull(c, frame[:2]); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint16(frame[:2]))
	if n > len(frame)-2 {
		return fmt.Errorf("DNS frame exceeds %d bytes", len(frame)-2)
	}
	if _, err := io.ReadFull(c, frame[2:2+n]); err != nil {
		return err
	}
	reply, err := userspaceDNSReply(frame[2 : 2+n])
	if err != nil || len(reply) == 0 {
		return fmt.Errorf("invalid TCP DNS query: %v", err)
	}
	binary.BigEndian.PutUint16(frame[:2], uint16(len(reply)))
	_, err = c.Write(append(frame[:2], reply...))
	return err
}
