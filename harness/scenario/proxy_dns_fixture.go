// Give proxy scenarios a real upstream DNS server and each daemon a private resolver file.

package scenario

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
)

func proxyDNSConfig(t *topology) error {
	if err := t.magicDNSConfig(); err != nil {
		return err
	}
	t.control.DNSConfig.Resolvers = []*dnstype.Resolver{{Addr: bridgeIP}}
	t.control.DNSConfig.ExtraRecords = append(
		t.control.DNSConfig.ExtraRecords,
		tailcfg.DNSRecord{Name: "quad100.tail.test", Type: "A", Value: "100.100.100.100"},
	)
	c, err := net.ListenPacket("udp4", bridgeIP+":53")
	if err != nil {
		return err
	}
	t.cleanup = append(t.cleanup, func() { c.Close() })
	tcp, err := net.Listen("tcp4", bridgeIP+":53")
	if err != nil {
		return err
	}
	t.cleanup = append(t.cleanup, func() { tcp.Close() })
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				var header [2]byte
				var packet [1232]byte
				for {
					if _, err := io.ReadFull(conn, header[:]); err != nil {
						return
					}
					n := int(binary.BigEndian.Uint16(header[:]))
					if n > len(packet) {
						return
					}
					if _, err := io.ReadFull(conn, packet[:n]); err != nil {
						return
					}
					out := proxyDNSAnswer(packet[:n])
					if out == nil {
						return
					}
					binary.BigEndian.PutUint16(header[:], uint16(len(out)))
					if _, err := conn.Write(append(header[:], out...)); err != nil {
						return
					}
				}
			}()
		}
	}()

	go func() {
		var packet [512]byte
		for {
			n, peer, err := c.ReadFrom(packet[:])
			if err != nil {
				return
			}
			out := proxyDNSAnswer(packet[:n])
			if out == nil {
				continue
			}
			_, _ = c.WriteTo(out, peer)
		}
	}()
	return nil
}

// prepareProxyNode gives the node a private resolv.conf naming the bridge resolver.
func prepareProxyNode(r *scenarioRun, n *node) error {
	if err := prepareDNSOS(n, dnsOSPlain); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(n.dir, "dns-etc/resolv.conf"), []byte("nameserver "+bridgeIP+"\n"), 0644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(n.dir, "dns-etc/hosts"), []byte("127.0.0.1 localhost\n::1 localhost\n"), 0644)
}

func proxyDNSAnswer(packet []byte) []byte {
	var m dnsmessage.Message
	if m.Unpack(packet) != nil || len(m.Questions) != 1 {
		return nil
	}
	m.Response = true
	m.Authoritative = true
	m.RecursionAvailable = true
	if !strings.HasSuffix(m.Questions[0].Name.String(), "external.test.") {
		m.RCode = dnsmessage.RCodeNameError
	}
	m.Authorities = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("test."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 30},
		Body: &dnsmessage.SOAResource{
			NS:      dnsmessage.MustNewName("ns.test."),
			MBox:    dnsmessage.MustNewName("hostmaster.test."),
			Serial:  1,
			Refresh: 30,
			Retry:   30,
			Expire:  30,
			MinTTL:  30,
		},
	}}
	if m.Questions[0].Type == dnsmessage.TypeA && strings.HasSuffix(m.Questions[0].Name.String(), "external.test.") {
		// An exit node drops traffic to its own LAN (bridgeIP), so names
		// dialed through it resolve to the exit side's internet host.
		a := netip.MustParseAddr(bridgeIP)
		if strings.HasSuffix(m.Questions[0].Name.String(), ".exit.external.test.") {
			a = netip.MustParseAddr(internetIP)
		}
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30},
			Body:   &dnsmessage.AResource{A: a.As4()},
		}}
	}
	if m.Questions[0].Type == dnsmessage.TypeAAAA && strings.HasSuffix(m.Questions[0].Name.String(), "external.test.") {
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 30},
			Body:   &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
		}}
	}
	out, err := m.Pack()
	if err != nil {
		return nil
	}
	return out
}
