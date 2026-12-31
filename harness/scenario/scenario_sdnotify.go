// Compare the systemd datagrams sent during startup, login and logout.

package scenario

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

func init() {
	register(scenarioDef{name: "sdnotify", nodes: 2, prepareNode: setNotifySocket,
		beforeUp: waitSDNotifyLogin, run: preparedRun(prepareSDNotify)})
	register(scenarioDef{name: "sdnotify-offline-expiry", nodes: 1, prepareNode: setNotifySocket,
		run: preparedRun(prepareSDNotifyOfflineExpiry)})
}

func sdNotifyPath(out string, i int) string {
	return filepath.Join(out, fmt.Sprintf("notify%d.sock", i))
}

func setNotifySocket(r *scenarioRun, n *node) error {
	n.env = append(n.env, "NOTIFY_SOCKET="+sdNotifyPath(r.out, n.index))
	return nil
}

func waitSDNotifyLogin(r scenarioRun) error {
	for _, n := range r.nodes {
		if err := waitPeers(r.ctx, n, 20*time.Second, "NeedsLogin", func(s nodeStatus) bool {
			return s.BackendState == "NeedsLogin"
		}); err != nil {
			return err
		}
	}
	return nil
}

func openSDNotifySocket(r *scenarioRun, i int) (*net.UnixConn, error) {
	path := sdNotifyPath(r.out, i)
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return nil, err
	}
	r.t.cleanup = append(r.t.cleanup, func() {
		conn.Close()
		os.Remove(path)
	})
	return conn, nil
}

func prepareSDNotify(r *scenarioRun) (bodyRun, error) {
	conns := make([]*net.UnixConn, r.def.nodes)
	for i := range conns {
		conn, err := openSDNotifySocket(r, i)
		if err != nil {
			return nil, err
		}
		conns[i] = conn
	}
	return func(r scenarioRun) error {
		for _, n := range r.nodes {
			if _, err := r.command(n, "logout"); err != nil {
				return err
			}
			messages, err := readSDNotify(conns[n.index])
			if err != nil {
				return err
			}
			if err := checkSDNotify(n, messages, true); err != nil {
				return err
			}
			r.record(n.hostname()+".sdnotify", messages)
		}
		for _, n := range r.nodes {
			if err := checkSDNotifyBackendFailure(r.ctx, n, conns[n.index]); err != nil {
				return err
			}
		}
		return nil
	}, nil
}

func readSDNotify(conn *net.UnixConn) ([]string, error) {
	if err := conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		return nil, err
	}
	var buf [8192]byte
	messages := []string{}
	for {
		n, err := conn.Read(buf[:])
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return messages, nil
		}
		if err != nil {
			return messages, err
		}
		messages = append(messages, string(buf[:n]))
	}
}

func checkSDNotifyBackendFailure(ctx context.Context, n *node, conn *net.UnixConn) error {
	n.stop()
	n.tun = "tailscale-device-name-too-long"
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	code, err := n.runToExit(ctx, n.impl)
	if err != nil || code != 1 {
		return fail("sdnotify backend failure exited %d: %v", code, err)
	}
	messages, err := readSDNotify(conn)
	if err != nil {
		return err
	}
	return checkSDNotify(n, messages, false)
}

func checkSDNotify(n *node, messages []string, startupStatus bool) error {
	omitted, err := n.omits("sdnotify")
	if err != nil {
		return err
	}
	if omitted && len(messages) != 0 {
		return fail("sdnotify omitted but sent %q", messages)
	}
	// The reference starts its backend and LocalAPI concurrently. Only the
	// initial NeedsLogin status can trade places with readiness.
	if startupStatus && len(messages) >= 2 && messages[0] == "STATUS=Needs login: " && messages[1] == "READY=1" {
		messages[0], messages[1] = messages[1], messages[0]
	}
	if !omitted && (len(messages) == 0 || messages[0] != "READY=1") {
		return fail("sdnotify expected READY=1 first, got %q", messages)
	}
	if !omitted && !startupStatus && len(messages) != 1 {
		return fail("sdnotify backend failure expected only READY=1, got %q", messages)
	}
	return nil
}

func prepareSDNotifyOfflineExpiry(r *scenarioRun) (bodyRun, error) {
	conn, err := openSDNotifySocket(r, 0)
	if err != nil {
		return nil, err
	}
	return func(r scenarioRun) error {
		n := r.nodes[0]
		omitted, err := n.omits("sdnotify")
		if err != nil || omitted {
			return err
		}
		return checkSDNotifyOfflineExpiry(r, n, conn)
	}, nil
}

func checkSDNotifyOfflineExpiry(r scenarioRun, n *node, conn *net.UnixConn) error {
	key, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	if !r.t.control.ExpireNodeKey(key) {
		return fail("control did not find node key")
	}
	if err := waitPeers(r.ctx, n, 20*time.Second, "expired key", func(s nodeStatus) bool {
		return s.BackendState == "NeedsLogin"
	}); err != nil {
		return err
	}
	server, err := url.Parse(r.t.url)
	if err != nil {
		return err
	}
	if _, err := inspectNetns(r.ctx, n, "iptables", "-A", "OUTPUT", "-p", "tcp",
		"--dport", server.Port(), "-j", "REJECT"); err != nil {
		return err
	}
	if _, err := readSDNotify(conn); err != nil {
		return err
	}
	code, body, err := n.localAPIRequest(r.ctx, "POST", "/localapi/v0/login-interactive", "")
	if err != nil || code != 204 {
		return fail("login-interactive: %d %q %v", code, body, err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	var buf [2048]byte
	for {
		size, err := conn.Read(buf[:])
		if err != nil {
			return fail("no expired-key status with control unreachable: %v", err)
		}
		if string(buf[:size]) == "STATUS=key expired; run 'tailscale up' to authenticate" {
			r.record("sdnotify.offline-expiry", string(buf[:size]))
			return nil
		}
	}
}
