// Run the login command and check the listener and daemon preferences it owns.

package scenario

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"subscale/harness/sys"
)

func webLoginCLI(r scenarioRun, remote webClientProbe) error {
	n := r.nodes[0]
	if _, err := r.command(n, "web", "--help"); err != nil {
		return err
	}
	if err := webLoginServer(r, remote); err != nil {
		return err
	}
	// Clearing RunWebClient leaves the pinned daemon's TCP listener bound.
	// The CLI owns its login listener and restores the daemon preference.
	if out, err := r.command(n, "get", "webclient"); err != nil || strings.TrimSpace(out) != "false" {
		return fail("web CLI did not restore webclient preference: %q %v", out, err)
	}
	cmd := n.cliCommand(r.ctx, 0, "web", "--cgi", "--readonly", "--prefix=/dashboard")
	cmd.Env = append(os.Environ(), "REQUEST_METHOD=GET", "SERVER_PROTOCOL=HTTP/1.1",
		"SCRIPT_NAME=/dashboard", "REQUEST_URI=/dashboard/api/auth",
		"REMOTE_ADDR=127.0.0.1", "HTTP_HOST=localhost")
	out, err := cmd.Output()
	if err != nil || !bytes.Contains(out, []byte("{\"serverMode\":\"readonly\",\"authorized\":false}\n")) {
		if exit, ok := err.(*exec.ExitError); ok {
			return fail("read-only CGI: %q %s %v", out, exit.Stderr, err)
		}
		return fail("read-only CGI: %q %v", out, err)
	}
	r.record("web.cgi.readonly", strings.ReplaceAll(string(out), "\r\n", "\n"))
	outText, err := r.command(n, "get", "webclient")
	if err != nil || strings.TrimSpace(outText) != "false" {
		return fail("read-only CGI changed webclient preference: %q %v", outText, err)
	}
	return nil
}

func webLoginServer(r scenarioRun, remote webClientProbe) error {
	ctx, cancel := context.WithTimeout(r.ctx, 45*time.Second)
	defer cancel()
	cmd := r.nodes[0].cliCommand(ctx, 0, "web", "--origin=web.test")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	waited := false
	defer func() {
		if !waited {
			stopProcess(cmd)
		}
	}()
	login := webClientProbe{scenarioRun: r, base: "http://127.0.0.1:8088", origin: "http://web.test"}
	ready, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	if err := sys.WaitFor(ready, func() (bool, error) {
		res, body, err := login.request(ready, "GET", "/api/auth", "")
		return err == nil && res.StatusCode == http.StatusOK && strings.Contains(body, "\"login\""), nil
	}); err != nil {
		return fail("web login listener: %v", err)
	}
	if err := remote.waitListener(true); err != nil {
		return err
	}
	if err := webLoginRequests(login); err != nil {
		return err
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		return err
	}
	err := cmd.Wait()
	waited = true
	if err != nil {
		return fail("web CLI interrupt: %v %s", err, stderr.String())
	}
	if res, _, err := login.request(r.ctx, "GET", "/api/auth", ""); err == nil {
		return fail("web CLI listener still serves HTTP %d after interrupt", res.StatusCode)
	}
	r.record("web.cli.interrupt", 0)
	return nil
}

func webLoginRequests(login webClientProbe) error {
	if err := login.checkAssets(false); err != nil {
		return err
	}
	for _, step := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", "/api/auth", "", 200},
		{"GET", "/api/auth/session/new", "", 401},
		{"GET", "/api/auth/session/wait", "", 401},
		{"GET", "/api/data", "", 200},
		{"POST", "/api/up", "  {}  ", 200},
		{"POST", "/api/device-details-click", "", 200},
		{"POST", "/api/routes", "{}", 404},
	} {
		if err := login.check(step.method, step.path, step.body, step.status); err != nil {
			return err
		}
	}
	if err := login.checkMetrics(); err != nil {
		return err
	}
	if _, err := login.command(login.nodes[0], "down"); err != nil {
		return err
	}
	if err := login.check("POST", "/api/up", "{}", 200); err != nil {
		return err
	}
	return waitPeers(login.ctx, login.nodes[0], 12*time.Second, "web up", func(s nodeStatus) bool {
		return s.BackendState == "Running"
	})
}
