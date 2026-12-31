// Observe a mem: daemon's registration and shutdown at control and systemd.

package scenario

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"syscall"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func init() {
	register(scenarioDef{name: "ephemeral-shutdown", nodes: 2, memoryState: true, sampleRef: true,
		prepareNode: setNotifySocket, run: preparedRun(prepareEphemeral)})
}

func prepareEphemeral(r *scenarioRun) (bodyRun, error) {
	online, err := openSDNotifySocket(r, 0)
	if err != nil {
		return nil, err
	}
	stalled, err := openSDNotifySocket(r, 1)
	if err != nil {
		return nil, err
	}
	registers := make(chan tailcfg.RegisterRequest, 8)
	reply := make(chan struct{}, 1)
	r.t.control.MaybeRejectRequest = func(req *http.Request) (int, string, string) {
		if req.URL.Path != "/machine/register" {
			return 0, "", ""
		}
		b, err := io.ReadAll(req.Body)
		req.Body.Close()
		var reg tailcfg.RegisterRequest
		if err == nil {
			err = json.Unmarshal(b, &reg)
		}
		if err != nil {
			return 400, "", err.Error()
		}
		req.Body = io.NopCloser(bytes.NewReader(b))
		select {
		case registers <- reg:
		default:
			return 500, "", "too many registrations"
		}
		if !reg.Expiry.IsZero() {
			// The first logout is released by the scenario. The second stalls
			// before testcontrol applies it, until the client cancels.
			select {
			case <-reply:
			case <-req.Context().Done():
				return http.StatusServiceUnavailable, "", "logout canceled"
			case <-r.ctx.Done():
				return http.StatusServiceUnavailable, "", "scenario ended"
			}
		}
		return 0, "", ""
	}
	return func(r scenarioRun) error {
		if len(registers) != len(r.nodes) {
			return fail("startup sent %d registrations, want %d", len(registers), len(r.nodes))
		}
		logins := map[key.NodePublic]tailcfg.RegisterRequest{}
		for range r.nodes {
			req := <-registers
			logins[req.NodeKey] = req
		}
		for i, conn := range []*net.UnixConn{online, stalled} {
			n := r.nodes[i]
			nodeKey, err := n.nodeKey(r.ctx)
			if err != nil {
				return err
			}
			if _, err := readSDNotify(conn); err != nil {
				return err
			}
			if err := checkEphemeralExit(r, n, logins[nodeKey], nodeKey, registers, reply); err != nil {
				return err
			}
			messages, err := readSDNotify(conn)
			if err != nil {
				return err
			}
			omitted, err := n.omits("sdnotify")
			if err != nil {
				return err
			}
			if !omitted && !slices.Equal(messages, []string{"STATUS=Stopped; run 'tailscale up' to log in"}) {
				return fail("shutdown systemd messages: got %q", messages)
			}
			r.record(n.hostname()+".shutdown.sdnotify", messages)
		}
		return nil
	}, nil
}

func checkEphemeralExit(r scenarioRun, n *node, login tailcfg.RegisterRequest, nodeKey key.NodePublic,
	registers <-chan tailcfg.RegisterRequest, reply chan<- struct{}) error {
	stalled := n.index == 1
	start := time.Now()
	if err := n.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(r.ctx, start.Add(6*time.Second))
	defer cancel()
	if err := checkEphemeralLogout(ctx, r, n, login.NLKey, nodeKey, registers); err != nil {
		return err
	}
	if !stalled {
		// Allow time for the response and teardown, well below the logout deadline.
		ctx, cancel = context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		reply <- struct{}{}
	}
	select {
	case <-n.done:
	case <-ctx.Done():
		if !stalled {
			return fail("daemon did not exit within two seconds of releasing the logout reply: %v", ctx.Err())
		}
		return fail("shutdown exceeded six seconds: %v", ctx.Err())
	}
	code, err := processExitCode(n.err)
	if err != nil || code != 0 {
		return fail("SIGTERM exit %d: %v", code, err)
	}
	r.record("shutdown.exit", code)
	if stalled {
		if elapsed := time.Since(start); elapsed < 4500*time.Millisecond {
			return fail("blocked shutdown exited in %v, want the five-second logout deadline", elapsed)
		}
	}
	if len(registers) != 0 {
		return fail("shutdown sent %d unexpected registrations", len(registers))
	}
	log, err := os.ReadFile(n.log.Name())
	if err != nil {
		return err
	}
	if !bytes.Contains(log, []byte("Switching ipn state Running -> Stopped")) {
		return fail("shutdown never transitioned from Running to Stopped")
	}
	r.record("shutdown.state", "Stopped")
	return recordEphemeralRegistration(r, login, nodeKey, time.Time{})
}

func recordEphemeralRegistration(r scenarioRun, req tailcfg.RegisterRequest, nodeKey key.NodePublic, expiry time.Time) error {
	if req.NodeKey != nodeKey || req.Ephemeral != expiry.IsZero() || !req.Expiry.Equal(expiry) {
		return fail("registration: current key=%v, ephemeral=%v, expiry=%s",
			req.NodeKey == nodeKey, req.Ephemeral, req.Expiry)
	}
	if req.NLKey.IsZero() || req.Hostinfo == nil {
		return fail("registration did not include NLKey and Hostinfo")
	}
	req.Hostinfo, req.NLKey = nil, key.NLPublic{}
	r.record("registration", req)
	return nil
}

func checkEphemeralLogout(ctx context.Context, r scenarioRun, n *node, nlKey key.NLPublic,
	nodeKey key.NodePublic, registers <-chan tailcfg.RegisterRequest) error {
	select {
	case req := <-registers:
		if req.NLKey != nlKey {
			return fail("logout changed the network lock key")
		}
		if err := recordEphemeralRegistration(r, req, nodeKey, time.Unix(123, 0)); err != nil {
			return err
		}
	case <-n.done:
		return fail("daemon exited before sending logout")
	case <-ctx.Done():
		return fail("timed out waiting for logout")
	}
	select {
	case <-n.done:
		return fail("daemon exited before control replied to logout")
	case <-time.After(100 * time.Millisecond):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
