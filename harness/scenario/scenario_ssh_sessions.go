// Exercise Linux SSH sessions with OpenSSH and the pinned Go client.

package scenario

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"subscale/harness/memory"
	"subscale/harness/sys"

	"tailscale.com/tailcfg"
)

func init() {
	register(scenarioDef{name: "ssh_accept", nodes: 2, setup: sshPolicySetup, matrix: matrixPairings, run: bodyRun((sshSessionChecks{}).run)},
		scenarioDef{
			name:   "ssh_recorders",
			nodes:  2,
			setup:  sshPolicySetup,
			matrix: matrixPairings,
			run:    bodyRun((sshSessionChecks{recorderFailure: true}).run),
		},
		scenarioDef{
			name:      "us-ssh",
			nodes:     2,
			userspace: []int{1},
			setup:     sshPolicySetup,
			matrix:    matrixPairings,
			run:       bodyRun((sshSessionChecks{userspaceOnly: true}).run),
		})
}

func sshCommand(ctx context.Context, client *node, ip, command string) (string, int, error) {
	return runOpenSSH(ctx, client, "-oLogLevel=ERROR", "-oConnectTimeout=5", "-l", "session-user", ip, command)
}

type sshSessionChecks struct {
	userspaceOnly, recorderFailure bool
}

func (checks sshSessionChecks) run(r scenarioRun) error {
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	nodes := r.nodes
	ctx, cancel := context.WithTimeout(r.ctx, 90*time.Second)
	defer cancel()
	if err := enableSSH(ctx, r.t, nodes); err != nil {
		return err
	}
	for _, n := range r.t.control.AllNodes() {
		caps := maps.Clone(n.CapMap)
		if caps == nil {
			caps = tailcfg.NodeCapMap{}
		}
		caps["ssh-env-vars"] = nil
		r.t.control.SetNodeCapMap(n.Key, caps)
	}
	for i, server := range nodes {
		if checks.userspaceOnly && !server.userspace {
			continue
		}
		client := nodes[1-i]
		ip, err := server.ipv4(ctx)
		if err != nil {
			return fmt.Errorf("SSH address: %v", err)
		}
		action := &tailcfg.SSHAction{Accept: true}
		if checks.recorderFailure {
			action.Recorders = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:1")}
			action.OnRecordingFailure = &tailcfg.SSHRecorderFailureAction{RejectSessionWithMessage: "session rejected"}
		}
		policy := sshPolicyFor(map[string]string{"session-user": "root"}, action, "SAFE_*", "LD_*")
		r.t.control.SetSSHPolicy(policy)
		expected, wantExit := "hi\n", 3
		if checks.recorderFailure {
			expected, wantExit = "session rejected\r\n", 254
		}
		var text string
		var exit int
		if err := sys.WaitFor(ctx, func() (bool, error) {
			var err error
			text, exit, err = sshCommand(ctx, client, ip, "echo hi; exit 3")
			return text == expected && exit == wantExit, err
		}); err != nil {
			return fmt.Errorf("SSH exec: %v; exit=%d output=%q", err, exit, text)
		}
		r.record(fmt.Sprintf("node%d.exec", i), commandOutput{Output: text, Exit: exit})
		if checks.recorderFailure {
			continue
		}
		omitted, err := server.omits("clientmetrics")
		if err != nil {
			return err
		}
		socket := ""
		if !omitted {
			socket = server.socket()
		}
		memoryPath := filepath.Join(server.dir, "ssh-two-sessions-rss.txt")
		cmd := sys.InNetns(ctx, client.netns(), self, "ssh-session-client", ip,
			strconv.Itoa(server.cmd.Process.Pid), memoryPath, socket)
		result, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("SSH sessions: %v: %s", err, result)
		}
		r.record(fmt.Sprintf("node%d.sessions", i), strings.TrimSpace(string(result)))
		if server.impl.daemon == oursImpl {
			report, err := os.ReadFile(memoryPath)
			if err != nil {
				return err
			}
			usage, err := memory.Parse(string(report))
			if err != nil {
				return err
			}
			fmt.Printf("%s: two sessions: %s\n", server.dir, usage)
			if err := usage.CheckAgainst(server.ceiling); err != nil {
				return err
			}
		}
		action.SessionDuration = 1500 * time.Millisecond
		r.t.control.SetSSHPolicy(policy)
		if err := sys.WaitFor(ctx, func() (bool, error) {
			var err error
			text, exit, err = sshCommand(ctx, client, ip, "exec sleep 3")
			return strings.Contains(text, "Session timeout of 1.5s elapsed."), err
		}); err != nil {
			return fmt.Errorf("SSH duration: %v; exit=%d output=%q", err, exit, text)
		}
		if err := os.WriteFile(filepath.Join(server.dir, "ssh-duration-output.txt"), []byte(text), 0600); err != nil {
			return err
		}
		// su's optional signal diagnostic races the mandated termination message.
		r.record(fmt.Sprintf("node%d.duration", i), commandOutput{Output: strings.ReplaceAll(text, "Hangup\n", ""), Exit: exit})
	}
	return nil
}
