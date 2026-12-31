// Verify that an approved OpenSSH connection survives an AcceptEnv widening only.

package scenario

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
)

func init() {
	register(scenarioDef{name: "ssh_check_material", nodes: 2, setup: sshPolicySetup, matrix: matrixPairings, run: bodyRun(sshCheckMaterial)})
}

func sshCheckMaterial(r scenarioRun) error {
	ctx, cancel := context.WithTimeout(r.ctx, 35*time.Second)
	defer cancel()
	server, client := r.nodes[0], r.nodes[1]
	r.t.control.SetSSHActionHandler(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(&tailcfg.SSHAction{Accept: true})
	})
	user := map[string]string{"session-user": "root"}
	action := &tailcfg.SSHAction{HoldAndDelegate: r.t.url + "/machine/ssh/action/material"}
	r.t.control.SetSSHPolicy(sshPolicyFor(user, action, "SAFE_ONE"))
	if err := enableSSH(ctx, r.t, r.nodes); err != nil {
		return err
	}
	n, ok := r.t.controlNode(server)
	if !ok {
		return fmt.Errorf("SSH server is missing from control")
	}
	caps := maps.Clone(n.CapMap)
	if caps == nil {
		caps = tailcfg.NodeCapMap{}
	}
	caps["ssh-env-vars"] = nil
	r.t.control.SetNodeCapMap(n.Key, caps)
	ip, err := server.ipv4(ctx)
	if err != nil {
		return err
	}
	cmd := openSSHCommand(ctx, client, "-oLogLevel=ERROR", "-l", "session-user", ip,
		"echo ready; read -r line && printf '%s\\n' \"$line\"; exec cat")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer in.Close()
	line, output, stop, err := startReady(cmd)
	if err != nil || line != "ready\n" {
		if stop != nil {
			stop()
		}
		return fmt.Errorf("checked connection readiness: %v %q %s", err, line, &stderr)
	}
	defer stop()
	r.t.control.SetSSHPolicy(sshPolicyFor(user, action, "SAFE_*"))
	if err := sys.WaitFor(ctx, func() (bool, error) {
		text, exit, err := runOpenSSH(ctx, client, "-oLogLevel=ERROR", "-oSetEnv=SAFE_TWO=published",
			"-l", "session-user", ip, "echo \"$SAFE_TWO\"")
		return text == "published\n" && exit == 0, err
	}); err != nil {
		return fmt.Errorf("widened policy publication: %w", err)
	}
	if _, err := io.WriteString(in, "kept\n"); err != nil {
		return fmt.Errorf("existing connection after widening: %w", err)
	}
	if line, err = output.ReadString('\n'); err != nil || line != "kept\n" {
		return fmt.Errorf("existing connection after widening: %v %q", err, line)
	}
	r.t.control.SetSSHPolicy(sshPolicyFor(user, action, "SAFE_TWO"))
	code, err := processExitCode(cmd.Wait())
	if err != nil || code != 255 || ctx.Err() != nil {
		return fmt.Errorf("existing connection after narrowing: %v exit %d: %s", err, code, &stderr)
	}
	r.record("check-policy", "widening retained connection, narrowing revoked it")
	return nil
}
