// Compare userspace TCP forwarding, delayed handshakes, identity and bulk memory.

package scenario

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"subscale/harness/command"
	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "us-tcp", nodes: 2, userspace: []int{1}, run: bodyRun(testLocalTCP.run)},
		scenarioDef{name: "us-subnet", nodes: 2, userspace: []int{1}, run: bodyRun(testSubnetTCP.run)},
		scenarioDef{name: "us-exit", nodes: 2, userspace: []int{1}, run: bodyRun(testExitUDP.run)})
	command.RegisterInternal("us-tcp-server", tcpForwardServer)
	command.RegisterInternal("us-tcp-client", tcpForwardClient)
}

func tcpForwardServer(ctx context.Context, args []string) error {
	if len(args) != 4 {
		return fmt.Errorf("usage: us-tcp-server ADDRESS SOCKET echo|close")
	}
	if args[3] != "echo" && args[3] != "close" {
		return fmt.Errorf("unknown mode %q; expected echo, close", args[3])
	}
	ln, err := net.Listen("tcp", args[1])
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Println(ln.Addr())
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(60 * time.Second))
			identity := "-"
			if args[2] != "-" {
				identity, err = forwardIdentity(ctx, args[2], "tcp", c.RemoteAddr().String())
				if err != nil {
					return
				}
			}
			if _, err := fmt.Fprintln(c, identity); err != nil {
				return
			}
			if args[3] == "close" {
				_, _ = io.WriteString(c, "done")
				return
			}
			if _, err := io.Copy(c, c); err != nil {
				return
			}
			_, _ = io.WriteString(c, "done")
		}()
	}
}

func forwardIdentity(ctx context.Context, socket, proto, address string) (string, error) {
	client := newLocalAPIClient(socket)
	defer client.transport.CloseIdleConnections()
	res, err := client.stream(ctx, "GET", "/localapi/v0/whois?proto="+proto+"&addr="+address, nil, nil, 0)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	var who struct {
		Node struct{ Addresses []netip.Prefix }
	}
	if err := json.NewDecoder(res.Body).Decode(&who); err != nil {
		return "", err
	}
	if res.StatusCode != 200 || len(who.Node.Addresses) == 0 {
		return "", fmt.Errorf("whois %s %s: %d", proto, address, res.StatusCode)
	}
	return who.Node.Addresses[0].Addr().String(), nil
}

func tcpForwardExchange(ctx context.Context, target, identity string, bytes int, proxy string) error {
	var c net.Conn
	var err error
	if proxy != "" {
		c, err = socks5Dial(ctx, proxy, target)
	} else {
		c, err = (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", target)
	}
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(60 * time.Second))
	r := bufio.NewReader(c)
	got, err := r.ReadString('\n')
	if err != nil || strings.TrimSpace(got) != identity {
		return fmt.Errorf("identity %q want %q: %v", got, identity, err)
	}
	payload := strings.Repeat("b6-echo!", 8192)
	data := make([]byte, len(payload))
	for remaining := bytes; remaining > 0; {
		n := min(remaining, len(payload))
		if _, err := io.WriteString(c, payload[:n]); err != nil {
			return err
		}
		if _, err := io.ReadFull(r, data[:n]); err != nil {
			return err
		}
		if string(data[:n]) != payload[:n] {
			return fmt.Errorf("TCP echo mismatch")
		}
		remaining -= n
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		return err
	}
	tail, err := io.ReadAll(r)
	if err != nil || string(tail) != "done" {
		return fmt.Errorf("half-close tail %q: %v", tail, err)
	}
	return nil
}

func tcpForwardClient(ctx context.Context, args []string) error {
	if len(args) != 5 && len(args) != 6 {
		return fmt.Errorf("usage: us-tcp-client ADDRESS IDENTITY refused|timeout|BYTES COUNT [PROXY]")
	}
	if args[3] == "refused" || args[3] == "timeout" {
		c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", args[1])
		if err == nil {
			c.Close()
			return fmt.Errorf("unexpected successful handshake")
		}
		if args[3] != "timeout" && !strings.Contains(err.Error(), "connection refused") {
			return err
		}
		if args[3] == "timeout" {
			if e, ok := err.(net.Error); !ok || !e.Timeout() {
				return err
			}
		}
		fmt.Println(args[3])
		return nil
	}
	bytes, err := strconv.Atoi(args[3])
	if err != nil {
		return err
	}
	count, err := strconv.Atoi(args[4])
	if err != nil {
		return err
	}
	proxy := ""
	if len(args) > 5 {
		proxy = args[5]
	}
	failures := make(chan error, count)
	var group sync.WaitGroup
	for range count {
		group.Go(func() { failures <- tcpForwardExchange(ctx, args[1], args[2], bytes, proxy) })
	}
	group.Wait()
	close(failures)
	for err := range failures {
		if err != nil {
			return err
		}
	}
	fmt.Println("echo and half-close passed")
	return nil
}

func tcpForwardListen(ctx context.Context, ns, host, socket, mode string) (string, func(), error) {
	self, err := sys.HarnessBinary()
	if err != nil {
		return "", nil, err
	}
	cmd := sys.InNetns(ctx, ns, self, "us-tcp-server", net.JoinHostPort(host, "0"), socket, mode)
	address, _, cleanup, err := startReady(cmd)
	if err != nil {
		return "", nil, err
	}
	return strings.TrimSpace(address), cleanup, nil
}

type tcpProbe struct {
	target, identity, mode string
	count                  int
	proxy                  string
}

func tcpForwardProbe(ctx context.Context, n *node, probe tcpProbe) error {
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	args := []string{self, "us-tcp-client", probe.target, probe.identity, probe.mode, strconv.Itoa(probe.count)}
	if probe.proxy != "" {
		args = append(args, probe.proxy)
	}
	cmd := sys.InNetns(ctx, n.netns(), args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fail("TCP %s %s: %v: %s", probe.target, probe.mode, err, out)
	}
	return nil
}

type userspaceTCPCheck int

const (
	testLocalTCP userspaceTCPCheck = iota
	testSubnetTCP
	testExitUDP
)

func (check userspaceTCPCheck) run(r scenarioRun) error {
	nodes := r.nodes
	a, b := nodes[0], nodes[1]
	sa, err := a.status(r.ctx)
	if err != nil {
		return err
	}
	sb, err := b.status(r.ctx)
	if err != nil {
		return err
	}
	if check == testLocalTCP {
		address, closeServer, err := tcpForwardListen(r.ctx, b.netns(), "127.0.0.1", b.socket(), "echo")
		if err != nil {
			return err
		}
		defer closeServer()
		_, port, _ := net.SplitHostPort(address)
		for _, ip := range sb.Self.TailscaleIPs {
			for range 3 {
				if err := tcpForwardProbe(
					r.ctx,
					a,
					tcpProbe{target: net.JoinHostPort(ip, port), identity: sa.Self.TailscaleIPs[0], mode: "65536", count: 1},
				); err != nil {
					return err
				}
			}
			r.record("local."+ip, "echo, whois and half-close passed")
		}
		if err := tcpForwardProbe(
			r.ctx,
			a,
			tcpProbe{target: net.JoinHostPort(sb.Self.TailscaleIPs[0], "1"), identity: "-", mode: "refused", count: 1},
		); err != nil {
			return err
		}
		r.record("closed", "refused")
		address, closeEarly, err := tcpForwardListen(r.ctx, b.netns(), "127.0.0.1", b.socket(), "close")
		if err != nil {
			return err
		}
		defer closeEarly()
		_, port, _ = net.SplitHostPort(address)
		for range 3 {
			if err := tcpForwardProbe(
				r.ctx,
				a,
				tcpProbe{target: net.JoinHostPort(sb.Self.TailscaleIPs[0], port), identity: sa.Self.TailscaleIPs[0], mode: "0", count: 1},
			); err != nil {
				return err
			}
		}
		r.record("server-close", "reconnect passed")
		return nil
	}
	return check.subnet(r, a, b)
}

func (check userspaceTCPCheck) subnet(run scenarioRun, a, b *node) error {
	hostNS, err := tcpForwardHosts(run.ctx, run.t, b)
	if err != nil {
		return err
	}
	routes := []netip.Prefix{netip.MustParsePrefix("10.123.0.0/24"), netip.MustParsePrefix("2001:db8:123::/64"),
		netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	if check == testSubnetTCP {
		routes = append(routes, netip.MustParsePrefix(userspaceViaSubnet))
	}
	prefixes, err := json.Marshal(routes)
	if err != nil {
		return err
	}
	if _, err := b.patchPrefs(run.ctx, fmt.Sprintf(`{"AdvertiseRoutesSet":true,"AdvertiseRoutes":%s}`, prefixes)); err != nil {
		return fmt.Errorf("advertise routes: %w", err)
	}
	sb, err := b.status(run.ctx)
	if err != nil {
		return err
	}
	k, err := sb.nodeKey()
	if err != nil {
		return err
	}
	run.t.control.SetSubnetRoutes(k, routes)
	waitCtx, cancel := context.WithTimeout(run.ctx, 15*time.Second)
	defer cancel()
	if err := sys.WaitFor(waitCtx, func() (bool, error) {
		st, err := a.status(waitCtx)
		if err != nil {
			return false, err
		}
		for _, p := range st.Peer {
			if p.ExitNodeOption {
				return true, nil
			}
		}
		return false, nil
	}); err != nil {
		return err
	}
	if _, err := a.patchPrefs(run.ctx, fmt.Sprintf(`{"RouteAllSet":true,"RouteAll":true,"ExitNodeIDSet":true,"ExitNodeID":%q}`, sb.Self.ID)); err != nil {
		return fmt.Errorf("select routes: %w", err)
	}
	if err := waitRoutes(run, a, "userspace-exit", func(r string) bool { return strings.Contains(r, "default dev") }); err != nil {
		return err
	}
	if check == testExitUDP {
		return userspaceExitUDP(run, hostNS, a, b)
	}
	for _, host := range []string{"10.123.0.2", "2001:db8:123::2", internetIP} {
		address, cleanup, err := tcpForwardListen(run.ctx, hostNS, host, "-", "echo")
		if err != nil {
			return err
		}
		err = tcpForwardProbe(run.ctx, a, tcpProbe{target: address, identity: "-", mode: "10485760", count: 8})
		cleanup()
		if err != nil {
			return err
		}
		run.record(host+".bulk", "8 x 10 MiB echo and half-close passed")
		if err := tcpForwardProbe(run.ctx, a, tcpProbe{target: net.JoinHostPort(host, "1"), identity: "-", mode: "refused", count: 1}); err != nil {
			return err
		}
		run.record(host+".closed", "refused")
	}
	cmd := sys.InNetns(run.ctx, b.netns(), "iptables", "-A", "OUTPUT", "-p", "tcp", "--dport", "9", "-j", "DROP")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("timeout firewall: %v %s", err, out)
	}
	if err := tcpForwardProbe(run.ctx, a, tcpProbe{target: net.JoinHostPort(internetIP, "9"), identity: "-", mode: "timeout", count: 1}); err != nil {
		return err
	}
	run.record("held-syn", "timeout without handshake")
	if err := userspaceSubnetUDP(run, hostNS, a); err != nil {
		return err
	}
	return userspaceViaTCP(run, hostNS, a)
}

func userspaceViaTCP(r scenarioRun, hostNS string, client *node) error {
	address, cleanup, err := tcpForwardListen(r.ctx, hostNS, "10.123.0.2", "-", "echo")
	if err != nil {
		return err
	}
	defer cleanup()
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	via := net.JoinHostPort(userspaceViaHost, port)
	if err := tcpForwardProbe(r.ctx, client, tcpProbe{target: via, identity: "-", mode: "65536", count: 1}); err != nil {
		return err
	}
	r.record("4via6.tcp", "IPv6 to IPv4 echo and half-close passed")
	return nil
}

func tcpForwardHosts(ctx context.Context, t *topology, router *node) (string, error) {
	const ns = "ts-forward-host"
	deleteNetns, err := sys.AddNetns(ctx, ns)
	if err != nil {
		return "", err
	}
	t.cleanup = append(t.cleanup, deleteNetns)
	commands := [][]string{
		{"link", "add", "tflan", "type", "veth", "peer", "name", "eth0", "netns", ns},
		{"link", "set", "tflan", "netns", router.netns()},
		{"-n", router.netns(), "addr", "add", "10.123.0.1/24", "dev", "tflan"},
		{"-n", router.netns(), "addr", "add", "2001:db8:123::1/64", "dev", "tflan", "nodad"},
		{"-n", router.netns(), "link", "set", "tflan", "up"},
		{"-n", router.netns(), "route", "add", internetIP + "/32", "via", "10.123.0.2", "dev", "tflan"},
		{"-n", ns, "addr", "add", "10.123.0.2/24", "dev", "eth0"},
		{"-n", ns, "addr", "add", "2001:db8:123::2/64", "dev", "eth0", "nodad"},
		{"-n", ns, "addr", "add", internetIP + "/32", "dev", "lo"},
		{"-n", ns, "link", "set", "lo", "up"},
		{"-n", ns, "link", "set", "eth0", "up"},
	}
	for _, args := range commands {
		if err := sys.IP(ctx, args...); err != nil {
			return "", err
		}
	}
	return ns, nil
}
