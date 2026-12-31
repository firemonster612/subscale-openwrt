// Exercise delegated SSH approvals and live policy revocation over the real Noise connection.

package scenario

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
)

func init() {
	register(scenarioDef{name: "ssh_check", nodes: 2, setup: sshPolicySetup, matrix: matrixPairings,
		run: bodyRun((sshCheckCases{modes: []sshCheckMode{sshApprove, sshDeny, sshClose}, teardown: true}).run)},
		scenarioDef{name: "ssh_revoke", nodes: 2, setup: sshPolicySetup, matrix: matrixPairings,
			run: bodyRun((sshCheckCases{modes: []sshCheckMode{sshPolicyWithdrawn, sshExpiry}}).run)})
}

type sshApproval struct {
	requested chan string
	approve   chan bool
	cancelled chan struct{}
	mu        sync.Mutex
	attempts  map[string]int
	url       string
}

func (a *sshApproval) serve(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.attempts[r.URL.String()]++
	attempt := a.attempts[r.URL.String()]
	a.mu.Unlock()
	if strings.HasSuffix(r.URL.Path, "/test") && attempt < 4 {
		if attempt == 1 {
			http.Error(w, "try again", http.StatusServiceUnavailable)
		} else if attempt == 2 {
			_, _ = w.Write([]byte("invalid JSON"))
		} else {
			_, _ = w.Write([]byte(`{"sessionDuration":"invalid"}`))
		}
		return
	}
	select {
	case a.requested <- r.URL.RawQuery:
	case <-r.Context().Done():
		return
	}
	select {
	case ok := <-a.approve:
		action := &tailcfg.SSHAction{Accept: ok, Reject: !ok, Message: "check resolved\n"}
		if ok && strings.HasSuffix(r.URL.Path, "/test") {
			action = &tailcfg.SSHAction{Message: "check again\n", HoldAndDelegate: a.url + "/machine/ssh/action/final?" + r.URL.RawQuery}
		}
		_ = json.NewEncoder(w).Encode(action)
	case <-r.Context().Done():
		a.cancelled <- struct{}{}
	}
}

func sshCheckPolicy(action *tailcfg.SSHAction) *tailcfg.SSHPolicy {
	return sshPolicyFor(map[string]string{"session-user": "root"}, action)
}

// sshCheckMode is how one SSH session of the check cases ends. Its value names the
// session's transcript key and output file.
type sshCheckMode string

const (
	// sshApprove, sshDeny and sshClose hold the session for the check delegate, which
	// approves, denies, or sees the client close first.
	sshApprove sshCheckMode = "approve"
	sshDeny    sshCheckMode = "deny"
	sshClose   sshCheckMode = "close"
	// sshPolicyWithdrawn and sshExpiry accept the session, then withdraw the policy or
	// let its rule expire.
	sshPolicyWithdrawn sshCheckMode = "policy"
	sshExpiry          sshCheckMode = "expiry"
)

// held reports whether the session waits for the check delegate.
func (m sshCheckMode) held() bool {
	return m == sshApprove || m == sshDeny || m == sshClose
}

type sshCheckCases struct {
	modes    []sshCheckMode
	teardown bool
}

func (checks sshCheckCases) run(r scenarioRun) error {
	nodes := r.nodes
	ctx, cancel := context.WithTimeout(r.ctx, 90*time.Second)
	defer cancel()
	r.ctx = ctx
	a := &sshApproval{requested: make(chan string, 4), approve: make(chan bool), cancelled: make(chan struct{}, 4),
		attempts: make(map[string]int), url: r.t.url}
	r.t.control.SetSSHActionHandler(a.serve)
	if err := enableSSH(ctx, r.t, nodes); err != nil {
		return err
	}
	for i, server := range nodes {
		ip, err := server.ipv4(ctx)
		if err != nil {
			return fmt.Errorf("SSH address: %v", err)
		}
		for _, mode := range checks.modes {
			if mode == sshClose && server.impl.daemon != oursImpl {
				continue
			}
			result, err := sshCheckRun(r, server, ip, mode, a)
			if err != nil {
				return fmt.Errorf("%s: %w", mode, err)
			}
			if mode != sshClose {
				r.record(fmt.Sprintf("node%d.%s.%s", i, r.name, mode), result)
			}
		}
	}
	if checks.teardown {
		for i, server := range nodes {
			if server.impl.daemon == oursImpl {
				if err := sshCheckTeardown(ctx, r.t, nodes[1-i], server, a); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func sshCheckStart(ctx context.Context, client *node, ip, command, path, marker string) (*exec.Cmd, error) {
	file, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	cmd := openSSHCommand(ctx, client, "-l", "session-user", ip, command)
	cmd.Stdout, cmd.Stderr = file, file
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	if err := sys.WaitFor(ctx, func() (bool, error) {
		exited := sys.Exited(cmd.Process.Pid)
		text, err := os.ReadFile(path)
		if err == nil && exited && !strings.Contains(string(text), marker) {
			err = fmt.Errorf("ssh exited: %q", text)
		}
		return strings.Contains(string(text), marker), err
	}); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("SSH waiting for %q: %w", marker, err)
	}
	return cmd, nil
}

func (a *sshApproval) resolve(ctx context.Context, mode sshCheckMode) error {
	rounds := 1
	if mode == sshApprove {
		rounds = 2
	}
	for range rounds {
		select {
		case query := <-a.requested:
			if strings.Contains(query, "$") || !strings.Contains(query, "ssh=session-user&local=root") {
				return fmt.Errorf("delegate expansion: %s", query)
			}
		case <-ctx.Done():
			return ctx.Err()
		}
		if mode == sshClose {
			return nil
		}
		select {
		case a.approve <- mode == sshApprove:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func sshCheckRun(r scenarioRun, server *node, ip string, mode sshCheckMode, a *sshApproval) (any, error) {
	ctx, t, client := r.ctx, r.t, r.nodes[1-server.index]
	action := &tailcfg.SSHAction{Accept: true}
	command, marker := "echo ready; sleep 30", "ready\n"
	check := mode.held()
	if check {
		action = &tailcfg.SSHAction{Message: "Approve at https://login.test/check\n", HoldAndDelegate: t.url +
			"/machine/ssh/action/test?src=$SRC_NODE_IP&sid=$SRC_NODE_ID&dst=$DST_NODE_IP&did=$DST_NODE_ID&ssh=$SSH_USER&local=$LOCAL_USER"}
		command, marker = "echo approved", action.Message
	}
	policy := sshCheckPolicy(action)
	t.control.SetSSHPolicy(policy)
	if !check {
		// Publication is asynchronous. The previous iteration denied access;
		// wait for acceptance before starting the session we will revoke.
		if err := sys.WaitFor(ctx, func() (bool, error) {
			_, code, err := probeSSH(ctx, client, ip, "session-user")
			return code == 0, err
		}); err != nil {
			return nil, err
		}
	}
	path := filepath.Join(server.dir, "ssh-"+string(mode)+".txt")
	cmd, err := sshCheckStart(ctx, client, ip, command, path, marker)
	if err != nil {
		return nil, err
	}
	defer func() { _ = cmd.Process.Kill() }()
	if check {
		if err := a.resolve(ctx, mode); err != nil {
			_ = cmd.Wait()
			return nil, err
		}
		if mode == sshClose {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			select {
			case <-a.cancelled:
				return "Noise request cancelled on connection close", nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	} else if mode == sshPolicyWithdrawn {
		t.control.SetSSHPolicy(&tailcfg.SSHPolicy{})
	} else if mode == sshExpiry {
		// testcontrol sends this fixed ServerTime with each map. Start the
		// expiry window after ready, so scheduler delays cannot expire the
		// rule before authentication and skip the live-session assertion.
		expires := time.Date(2020, 8, 3, 0, 0, 2, 1, time.UTC)
		expiring := sshCheckPolicy(action)
		expiring.Rules[0].RuleExpires = &expires
		t.control.SetSSHPolicy(expiring)
	}
	err = cmd.Wait()
	exit := 0
	var failure *exec.ExitError
	if errors.As(err, &failure) {
		exit = failure.ExitCode()
	} else if err != nil {
		return nil, err
	}
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if (mode == sshApprove && (exit != 0 || !strings.Contains(string(text), "approved\n"))) || (mode != sshApprove && exit != 255) {
		return nil, fmt.Errorf("exit %d output %q", exit, text)
	}
	return commandOutput{Output: withoutKnownHostsWarning(string(text)), Exit: exit}, nil
}
