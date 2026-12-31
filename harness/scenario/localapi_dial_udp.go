// Relay UDP peer traffic through the public LocalAPI upgrade.

package scenario

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"

	"subscale/harness/command"
	"subscale/harness/sys"
)

func init() {
	command.RegisterInternal("dial-udp-echo", func(_ context.Context, _ []string) error {
		c, err := net.ListenPacket("udp4", "0.0.0.0:0")
		if err != nil {
			return err
		}
		defer c.Close()
		_, port, _ := net.SplitHostPort(c.LocalAddr().String())
		fmt.Println(port)
		var packet [1280]byte
		for {
			n, addr, err := c.ReadFrom(packet[:])
			if err != nil {
				return err
			}
			if _, err := c.WriteTo(packet[:n], addr); err != nil {
				return err
			}
		}
	})
}

func dialUDP(ctx context.Context, client, server *node, peer string) error {
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	cmd := sys.InNetns(ctx, server.netns(), self, "dial-udp-echo")
	port, _, stop, err := startReady(cmd)
	if err != nil {
		return err
	}
	defer stop()
	for _, network := range []string{"udp", "udp4"} {
		if err := checkUDPRelay(client.socket(), peer, strings.TrimSpace(port), network); err != nil {
			return err
		}
	}
	return nil
}

func checkUDPRelay(socket, peer, port, network string) error {
	res, c, err := rawDial(socket, peer, port, network)
	if err != nil {
		return err
	}
	defer c.Close()
	if res.StatusCode != 101 {
		return fmt.Errorf("%s relay: %d", network, res.StatusCode)
	}
	// The reference flushes 101 before Hijack, so its background read can
	// take the first byte of our first write and relay it as its own
	// datagram, which UDP may reorder. A 1-byte probe cannot be split, and
	// its echo proves the relay is hijacked before whole messages follow.
	// Repeated messages verify the socket remains usable after each datagram.
	for _, text := range []string{"!", "first datagram", "second datagram"} {
		if _, err := io.WriteString(c, text); err != nil {
			return err
		}
		data := make([]byte, len(text))
		if _, err := io.ReadFull(c, data); err != nil {
			return err
		}
		if string(data) != text {
			return fmt.Errorf("%s echo: %q", network, data)
		}
	}
	return nil
}
