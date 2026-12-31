// Compare Taildrive share management over the CLI and the LocalAPI socket.

package scenario

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "drive", nodes: 2, matrix: matrixPairings, setup: driveSetup,
		prepareNode: driveTestOwner, run: bodyRun(driveShares),
		line: func(key, raw string, _ func(string) string) (string, bool) {
			return raw, key != "node0.cli" && key != "node1.cli"
		}})
}

func driveSetup(r *scenarioRun) error {
	r.t.control.AllOnline = true
	r.t.control.MagicDNSDomain = "drive.tail.test"
	return nil
}

const driveSharesPath = "/localapi/v0/drive/shares"

func driveShares(r scenarioRun) error {
	n := r.nodes[0]
	dir := filepath.Join(n.dir, "share")
	if err := os.Mkdir(dir, 0o755); err != nil {
		return err
	}
	if err := driveRequest(r, "GET", driveSharesPath, "", 403); err != nil {
		return err
	}
	key, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	r.t.control.SetNodeCapMap(key, tailcfg.NodeCapMap{nodecap.TaildriveShare: nil})
	if err := waitDriveShares(r, http.StatusOK); err != nil {
		return err
	}
	omitted, err := n.omits("unixsocketidentity")
	if err != nil {
		return err
	}
	if omitted {
		return driveRequest(r, "PUT", driveSharesPath, fmt.Sprintf(`{"name":"docs","path":%q}`, dir), 500)
	}
	if err := driveLogicalPath(r, dir); err != nil {
		return err
	}
	if err := driveShareEdits(r, dir); err != nil {
		return err
	}
	args := []string{"debug", "watch-ipn", "--initial-drive-shares", "--count=1"}
	out, stderr, code, err := n.cli(r.ctx, args...)
	if err != nil {
		return err
	}
	r.record("drive.watch-shares", cliResult{
		Args: args, Exit: code, Stdout: strings.ReplaceAll(out, n.dir, "<node>"), Stderr: stderr,
	})
	if err := n.restart(r.ctx, n.impl); err != nil {
		return err
	}
	if err := waitDriveShares(r, http.StatusOK); err != nil {
		return err
	}
	if err := driveListAfterRestart(r, dir); err != nil {
		return err
	}
	if err := driveCLI(r, 0, "unshare", " B "); err != nil {
		return err
	}
	if err := driveCLI(r, 0, "unshare", "z"); err != nil {
		return err
	}
	if err := driveRequest(r, "GET", driveSharesPath, "", 200); err != nil {
		return err
	}
	if err := driveSupervision(r); err != nil {
		return err
	}
	r.t.control.SetNodeCapMap(key, nil)
	if err := waitDriveShares(r, 403); err != nil {
		return err
	}
	self := r.t.control.Node(key).Clone()
	//lint:ignore SA1019 Exercise a legacy-only Taildrive grant.
	self.Capabilities = []tailcfg.NodeCapability{nodecap.TaildriveShare}
	self.CapMap = nil
	r.t.control.UpdateNode(self)
	if err := waitDriveShares(r, 200); err != nil {
		return err
	}
	r.record("legacy drive:share", "allowed")
	return nil
}

func driveLogicalPath(r scenarioRun, dir string) error {
	n := r.nodes[0]
	link := filepath.Join(n.dir, "link")
	if err := os.Symlink(dir, link); err != nil {
		return err
	}
	cmd := n.cliCommand(r.ctx, 0, "drive", "share", "linked", ".")
	cmd.Dir, cmd.Env = link, append(os.Environ(), "PWD="+link)
	out, err := cmd.Output()
	if err != nil || string(out) != "Sharing \".\" as \"linked\"\n" {
		return fail("drive share from symlinked directory: %q (%v)", out, err)
	}
	if err := driveRequest(r, "GET", driveSharesPath, "", 200); err != nil {
		return err
	}
	return driveCLI(r, 0, "unshare", "linked")
}

func driveListAfterRestart(r scenarioRun, dir string) error {
	out, stderr, code, err := r.nodes[0].cli(r.ctx, "drive", "list")
	want := fmt.Sprintf("name    %-*s    as\n----    %s    ----\nb       %s    root\nz       %s    root\n",
		len(dir), "path", strings.Repeat("-", len(dir)), dir, dir)
	if err != nil || code != 0 || stderr != "" || out != want {
		return fail("drive list after restart: got %d %q %q (%v), want %q", code, out, stderr, err, want)
	}
	r.record("drive list after restart", "b, z")
	return nil
}

func waitDriveShares(r scenarioRun, want int) error {
	ctx, cancel := context.WithTimeout(r.ctx, 12*time.Second)
	defer cancel()
	return sys.WaitFor(ctx, func() (bool, error) {
		status, _, err := r.nodes[0].localAPIRequest(ctx, "GET", driveSharesPath, "")
		return status == want, err
	})
}

func driveShareEdits(r scenarioRun, dir string) error {
	if err := driveCLI(r, 0, "share", " Z ", dir+"/./"); err != nil {
		return err
	}
	for _, step := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", driveSharesPath, "", 200},
		{"PUT", driveSharesPath, fmt.Sprintf(`{"name":"A1","path":%q,"who":"ignored"}`, dir), 201},
		{"PUT", driveSharesPath, fmt.Sprintf(`{"name":"bad!","path":%q}`, dir), 400},
		{"PUT", driveSharesPath, fmt.Sprintf(`{"name":"a","path":%q}`, dir+"/missing"), 400},
		{"POST", driveSharesPath, `["a1","Z"]`, 400},
		{"POST", driveSharesPath, `["A1","b"]`, 404},
		{"DELETE", driveSharesPath, "bad!", 500},
		{"PATCH", driveSharesPath, "", 405},
		{"PUT", "/localapi/v0/drive/fileserver-address", "token|127.0.0.1:1234", 201},
		{"GET", "/localapi/v0/drive/fileserver-address", "", 405},
	} {
		if err := driveRequest(r, step.method, step.path, step.body, step.status); err != nil {
			return err
		}
	}
	if err := driveCLI(r, 0, "rename", "a1", " B "); err != nil {
		return err
	}
	if err := driveCLI(r, 1, "share", "bad!", dir); err != nil {
		return err
	}
	return driveRequest(r, "GET", driveSharesPath, "", 200)
}

func driveRequest(r scenarioRun, method, path, body string, want int) error {
	n := r.nodes[0]
	status, response, err := n.localAPIRequest(r.ctx, method, path, body)
	if err != nil || status != want {
		return fail("drive %s %s: got %d %q (%v), want %d", method, path, status, response, err, want)
	}
	r.record(method+" "+path, strings.ReplaceAll(response, n.dir, "<node>"))
	return nil
}

func driveCLI(r scenarioRun, want int, args ...string) error {
	n := r.nodes[0]
	out, stderr, code, err := n.cli(r.ctx, append([]string{"drive"}, args...)...)
	if err != nil || code != want {
		return fail("drive %s: exit %d, want %d: %s%s %v", args[0], code, want, out, stderr, err)
	}
	r.record("drive "+args[0], strings.ReplaceAll(out+stderr, n.dir, "<node>"))
	return nil
}
