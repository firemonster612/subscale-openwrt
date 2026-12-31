// Compare dial validation, permissions and caller-owned dialing with the pinned server.

package scenario

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"subscale/harness/command"
	"subscale/harness/sys"

	"tailscale.com/tailcfg"
)

const dialUnacceptedHost = "198.18.0.99"

func dialUnacceptedRoute(ctx context.Context, t *topology, client, server *node) error {
	k, err := client.nodeKey(ctx)
	if err != nil {
		return err
	}
	if n, ok := t.controlNode(server); ok {
		peer := n.Clone()
		peer.AllowedIPs = append(peer.AllowedIPs, netip.MustParsePrefix(dialUnacceptedHost+"/32"))
		if !t.control.AddRawMapResponse(k, &tailcfg.MapResponse{PeersChanged: []*tailcfg.Node{peer}}) {
			return fmt.Errorf("inject unaccepted dial route")
		}
		return sys.WaitFor(ctx, func() (bool, error) {
			body, err := client.localAPI(ctx, localAPIStatusPath)
			return strings.Contains(body, dialUnacceptedHost+"/32"), err
		})
	}
	return fmt.Errorf("dial route peer missing")
}

func init() {
	command.RegisterInternal("dial-echo", func(_ context.Context, _ []string) error {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer listener.Close()
		fmt.Println(listener.Addr())
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		defer conn.Close()
		_, err = io.Copy(conn, conn)
		return err
	})
}

func ncEcho(ctx context.Context, n *node, binary string) error {
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	server := sys.InNetns(ctx, n.netns(), self, "dial-echo")
	address, _, stop, err := startReady(server)
	if err != nil {
		return err
	}
	defer stop()
	host, port, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return err
	}
	cmd := sys.InNetns(ctx, n.netns(), append([]string{binary}, n.cliArgs("nc", host, port)...)...)
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	defer cmd.Process.Kill()
	payload := strings.Repeat("echo8", 1024)
	if _, err := io.WriteString(in, payload); err != nil {
		return err
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(out, got); err != nil {
		return err
	}
	in.Close()
	if err := cmd.Wait(); err != nil {
		return err
	}
	if err := server.Wait(); err != nil {
		return err
	}
	if string(got) != payload {
		return fmt.Errorf("nc direct echo differs")
	}
	return nil
}

func dialHTTP(r scenarioRun, n *node, ip string) error {
	client := n.localAPIClient()
	defer client.transport.CloseIdleConnections()
	for i, test := range []struct {
		method, host, port, upgrade, network string
		code                                 int
		body                                 string
	}{
		{"GET", "", "", "", "", 405, "POST required\n"},
		{"POST", "", "", "", "", 400, "bad ts-dial upgrade\n"},
		{"POST", "", "", "ts-dial", "", 400, "missing Dial-Host or Dial-Port header\n"},
		{"POST", "127.0.0.1", "1", "ts-dial", "", 200, ""},
		{"POST", dialUnacceptedHost, "1", "ts-dial", "", 200, ""},
		{"POST", "127.0.0.1", "7", "ts-dial", "udp", 200, ""},
		{"POST", "127.0.0.1", "7", "ts-dial", "udp4", 200, ""},
		{"POST", "127.0.0.1", "7", "ts-dial", "udp6", 200, ""},
		{"POST", "::1", "7", "ts-dial", "udp6", 200, ""},
		{"POST", "127.0.0.1", "7", "ts-dial", "tcp6", 200, ""},
		{"POST", ip, "1", "ts-dial", "udp6", 502, "no suitable address found"},
		{"POST", ip, "1", "ts-dial", "", 502, "connect: connection refused"},
	} {
		headers := http.Header{
			"Connection":   {"upgrade"},
			"Upgrade":      {test.upgrade},
			"Dial-Host":    {test.host},
			"Dial-Port":    {test.port},
			"Dial-Network": {test.network},
		}
		res, err := client.stream(r.ctx, test.method, "/localapi/v0/dial", nil, headers, 0)
		if err != nil {
			return err
		}
		if res.StatusCode != test.code {
			res.Body.Close()
			return fail("dial HTTP %d: %d, want %d", i, res.StatusCode, test.code)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			return fmt.Errorf("dial HTTP %d: %w", i, err)
		}
		if test.code != 502 && string(body) != test.body {
			return fail("dial HTTP %d: %d %q", i, res.StatusCode, body)
		}
		if test.code == 200 && (res.Header.Get("Dial-Self") != "true" || res.Header.Get("Dial-Addr") != net.JoinHostPort(test.host, test.port)) {
			return fail("dial HTTP did not return caller-owned address")
		}
		if test.code == 502 && !strings.Contains(string(body), test.body) {
			return fail("dial failure: %q", body)
		}
		r.record(fmt.Sprintf("node%d.dial-http%d", n.index, i), localAPICode{Code: res.StatusCode, Body: string(body)})
	}
	return nil
}
