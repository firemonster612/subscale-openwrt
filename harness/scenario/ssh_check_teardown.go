// Verify prompt cancellation on logout and profile switch in our daemon.

package scenario

import (
	"context"
	"fmt"
	"path/filepath"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
)

func sshCheckTeardown(ctx context.Context, t *topology, client, server *node, a *sshApproval) error {
	profiles, err := profileList(ctx, server)
	if err != nil || len(profiles) != 1 {
		return fmt.Errorf("check teardown profile: %v %v", profiles, err)
	}
	for _, mode := range []string{"profile", "logout"} {
		if err := sshWaitForTeardown(ctx, t, client, server, a, mode); err != nil {
			return err
		}
		if mode == "profile" {
			err = sshCheckMutation(ctx, server, "POST", "/localapi/v0/profiles/"+string(profiles[0].ID))
		} else {
			_, _, code, err := server.cli(ctx, server.upArgs(t.url, 0, "--ssh", "--timeout=10s")...)
			if code != 0 {
				return fmt.Errorf("check logout recovery: %d %v", code, err)
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func sshWaitForTeardown(ctx context.Context, t *topology, client, server *node, a *sshApproval, mode string) error {
	if err := sys.WaitFor(ctx, func() (bool, error) {
		st, err := server.status(ctx)
		return st.BackendState == "Running", err
	}); err != nil {
		return err
	}
	ip, err := server.ipv4(ctx)
	if err != nil {
		return fmt.Errorf("check teardown address: %v", err)
	}
	action := &tailcfg.SSHAction{Message: "check pending\n", HoldAndDelegate: t.url + "/machine/ssh/action/cancel?ssh=$SSH_USER&local=$LOCAL_USER"}
	t.control.SetSSHPolicy(sshCheckPolicy(action))
	cmd, err := sshCheckStart(ctx, client, ip, "true", filepath.Join(server.dir, "ssh-"+mode+".txt"), action.Message)
	if err != nil {
		return err
	}
	defer stopProcess(cmd)
	if err := a.resolve(ctx, "close"); err != nil {
		return err
	}
	endpoint, method := "logout", "POST"
	if mode == "profile" {
		endpoint, method = "profiles/", "PUT"
	}
	err = sshCheckMutation(ctx, server, method, "/localapi/v0/"+endpoint)
	if err != nil {
		return err
	}
	select {
	case <-a.cancelled:
	case <-ctx.Done():
		return fmt.Errorf("check %s cancellation: %w", mode, ctx.Err())
	}
	return nil
}

func sshCheckMutation(ctx context.Context, n *node, method, path string) error {
	code, body, err := n.localAPIRequest(ctx, method, path, "")
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("%s %s: %d %s", method, path, code, body)
	}
	return nil
}
