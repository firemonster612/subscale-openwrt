// Check kernel socket lifetime and bounded UDP admission with real deadlines.

package scenario

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"subscale/harness/command"
	"subscale/harness/sys"
)

func init() {
	command.RegisterInternal("us-udp-lifetime", udpForwardLifetime)
	command.RegisterInternal("us-udp-bound", udpForwardBound)
}

func udpForwardBound(ctx context.Context, args []string) error {
	c, err := net.ListenPacket("udp4", ":"+args[1])
	if err != nil {
		fmt.Println("bound")
		return nil
	}
	c.Close()
	fmt.Println("free")
	return nil
}

func udpForwardPort(c net.Conn) (string, error) {
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte("port")); err != nil {
		return "", err
	}
	var data [32]byte
	n, err := c.Read(data[:])
	if err != nil {
		return "", err
	}
	port := string(data[:n])
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return "", err
	}
	return port, nil
}

func udpForwardFlood(ctx context.Context, address string, established net.Conn, wantPort string) error {
	const excessFlows = 1024
	sockets := make([]net.Conn, 0, excessFlows)
	defer func() {
		for _, c := range sockets {
			c.Close()
		}
	}()
	for range excessFlows {
		c, err := (&net.Dialer{}).DialContext(ctx, "udp4", address)
		if err != nil {
			return err
		}
		sockets = append(sockets, c)
		if _, err := c.Write([]byte("port")); err != nil {
			return err
		}
	}
	deadline := time.Now().Add(time.Second)
	var reply [32]byte
	for i, c := range sockets {
		if err := c.SetReadDeadline(deadline); err != nil {
			return err
		}
		if n, err := c.Read(reply[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
			return fmt.Errorf("excess UDP flow %d: got %d reply bytes, error %v", i, n, err)
		}
	}
	if port, err := udpForwardPort(established); err != nil || port != wantPort {
		return fmt.Errorf("established UDP flow after flood: port %q, error %v", port, err)
	}
	return nil
}

func udpForwardLifetime(ctx context.Context, args []string) error {
	if len(args) != 5 {
		return fmt.Errorf("usage: us-udp-lifetime ADDRESS FIRST_ADDRESS NAMESPACE ref|ours")
	}
	if args[4] != "ref" && args[4] != "ours" {
		return fmt.Errorf("unknown implementation %q; expected ref, ours", args[4])
	}
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	var sockets []net.Conn
	defer func() {
		for _, c := range sockets {
			c.Close()
		}
	}()
	open := func(address string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, "udp4", address)
		if err == nil {
			sockets = append(sockets, c)
		}
		return c, err
	}
	ports := make([]string, 64)
	started := time.Now()
	for i := range 64 {
		address := args[1]
		if i == 0 {
			address = args[2]
		}
		c, err := open(address)
		if err != nil {
			return err
		}
		ports[i], err = udpForwardPort(c)
		if err != nil {
			return fmt.Errorf("flow %d: %w", i, err)
		}
	}
	extra, err := open(args[1])
	if err != nil {
		return err
	}
	_, err = udpForwardPort(extra)
	if (args[4] == "ours") != (err != nil) {
		return fmt.Errorf("flow cap for %s: %v", args[4], err)
	}
	if args[4] == "ours" {
		if err := udpForwardFlood(ctx, args[1], sockets[1], ports[1]); err != nil {
			return err
		}
	}
	lastUDPUse := time.Now()
	bound := func(port, want string) error {
		out, err := sys.InNetns(ctx, args[3], self, "us-udp-bound", port).CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != want {
			return fmt.Errorf("port %s want %s: %v %s", port, want, err, out)
		}
		return nil
	}
	for _, port := range ports {
		if err := bound(port, "bound"); err != nil {
			return err
		}
	}
	waitUntil := func(deadline time.Time) error {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	if err := waitUntil(started.Add(32 * time.Second)); err != nil {
		return err
	}
	if err := bound(ports[0], "free"); err != nil {
		return err
	}
	if err := bound(ports[1], "bound"); err != nil {
		return err
	}
	if _, err := udpForwardPort(extra); err != nil {
		return fmt.Errorf("DNS expiry did not free capacity: %w", err)
	}
	if err := waitUntil(lastUDPUse.Add(123 * time.Second)); err != nil {
		return err
	}
	for _, port := range ports {
		if err := bound(port, "free"); err != nil {
			return err
		}
	}
	if _, err := udpForwardPort(sockets[1]); err != nil {
		return fmt.Errorf("expired flow could not reopen: %w", err)
	}
	return nil
}
