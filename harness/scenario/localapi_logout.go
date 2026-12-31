// Keep a disconnected logout's completion away from a reused LocalAPI connection.

package scenario

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "localapi-logout-disconnect", nodes: 2, run: preparedRun(logoutDisconnect)})
}

func logoutDisconnect(r *scenarioRun) (bodyRun, error) {
	return prepareLogoutDisconnect(r.t), nil
}

// Install before starting the daemon so every control request sees the same hook.
func prepareLogoutDisconnect(t *topology) bodyRun {
	started, release := make(chan struct{}, 1), make(chan struct{})
	t.control.MaybeRejectRequest = func(r *http.Request) (int, string, string) {
		if r.URL.Path != "/machine/register" {
			return 0, "", ""
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return 400, "", err.Error()
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		var req struct{ Expiry time.Time }
		if err := json.Unmarshal(body, &req); err != nil {
			return 400, "", err.Error()
		}
		if !req.Expiry.IsZero() && req.Expiry.Before(time.Now()) {
			started <- struct{}{}
			<-release
		}
		return 0, "", ""
	}
	return func(r scenarioRun) error {
		return logoutWithClosedSocket(r, r.nodes[0], started, release)
	}
}

// tsmpPingRequest is a raw LocalAPI TSMP ping of the peer address it formats.
const tsmpPingRequest = "POST /localapi/v0/ping?ip=%s&type=TSMP HTTP/1.1\r\nHost: local-tailscaled.sock\r\nContent-Length: 0\r\n\r\n"

func logoutWithClosedSocket(r scenarioRun, n *node, started <-chan struct{}, release chan<- struct{}) error {
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	defer close(release)
	var peerIP string
	if err := sys.WaitFor(ctx, func() (bool, error) {
		code, body, err := n.localAPIRequest(ctx, "GET", localAPIStatusPath, "")
		if err != nil {
			return false, err
		}
		snapshot, err := decodeStatus(body)
		if code != 200 || err != nil {
			return false, fail("invalid status before logout: %d %s", code, body)
		}
		for _, peer := range snapshot.Peer {
			if peer != nil && len(peer.TailscaleIPs) > 0 {
				peerIP = peer.TailscaleIPs[0]
			}
		}
		return peerIP != "", nil
	}); err != nil {
		return err
	}
	dial := func() (net.Conn, error) {
		return n.localAPIClient().raw(context.Background(), net.Dialer{Timeout: time.Second})
	}
	logout, err := dial()
	if err != nil {
		return err
	}
	defer logout.Close()
	if _, err := io.WriteString(logout, "POST /localapi/v0/logout HTTP/1.1\r\nHost: local-tailscaled.sock\r\nContent-Length: 0\r\n\r\n"); err != nil {
		return err
	}
	select {
	case <-started:
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := logout.Close(); err != nil {
		return err
	}
	// A completed status request establishes that the replacement is accepted
	// before the delayed control reply can arrive. Keep its socket open.
	status, err := dial()
	if err != nil {
		return err
	}
	defer status.Close()
	reader := bufio.NewReader(status)
	requestStatus := func() error {
		if err := status.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			return err
		}
		if _, err := io.WriteString(status, "GET /localapi/v0/status HTTP/1.1\r\nHost: local-tailscaled.sock\r\n\r\n"); err != nil {
			return err
		}
		res, err := http.ReadResponse(reader, nil)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			return err
		}
		if res.StatusCode != 200 || !bytes.Contains(body, []byte(`"BackendState"`)) {
			return fail("status client received logout reply: %d %s", res.StatusCode, body)
		}
		return nil
	}
	if err := requestStatus(); err != nil {
		return err
	}
	// The reply guard already rejects idle and streaming slots. A pending
	// ping exposes the stale callback while this status client's slot is deferred.
	if _, err := fmt.Fprintf(status, tsmpPingRequest, peerIP); err != nil {
		return err
	}
	// A request on another socket lets the event loop dispatch the pending ping.
	if code, _, err := n.localAPIRequest(ctx, "GET", localAPIStatusPath, ""); err != nil || code != 200 {
		return fmt.Errorf("ping barrier: %d %v", code, err)
	}
	release <- struct{}{}
	if err := status.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		return err
	}
	if _, err := reader.ReadByte(); err == nil {
		return fail("status client received an unsolicited logout reply")
	} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
		return fmt.Errorf("status connection after logout: %w", err)
	}
	if err := status.Close(); err != nil {
		return err
	}
	if err := checkDisconnectedLogout(ctx, n); err != nil {
		return err
	}
	r.record("logout.disconnected", "node logged out; replacement received only status replies")
	return nil
}

func checkDisconnectedLogout(ctx context.Context, n *node) error {
	code, body, err := n.localAPIRequest(ctx, "GET", localAPIStatusPath, "")
	if err != nil || code != 200 || !bytes.Contains([]byte(body), []byte(`"BackendState"`)) {
		return fail("status after logout: %d %s %v", code, body, err)
	}
	code, body, err = n.localAPIRequest(ctx, "GET", "/localapi/v0/prefs", "")
	if err != nil {
		return err
	}
	var prefs struct {
		LoggedOut, WantRunning bool
		Config                 json.RawMessage
	}
	if code != 200 || json.Unmarshal([]byte(body), &prefs) != nil || !prefs.LoggedOut || prefs.WantRunning {
		return fail("disconnected client prevented logout: %d %s", code, body)
	}
	if n.impl.daemon == oursImpl && !bytes.Equal(bytes.TrimSpace(prefs.Config), []byte("null")) {
		return fail("disconnected logout did not clear daemon identity: %s", prefs.Config)
	}
	return nil
}
