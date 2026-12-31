// Exercise LocalAPI peer credentials and HEAD framing over real Unix sockets.

package scenario

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/sys"
)

// localAPIHeadScenario checks HEAD replies, a bus watcher left behind, and raw requests.
func localAPIHeadScenario(r scenarioRun) error {
	n := r.nodes[0]
	if err := localAPIHead(r, n); err != nil {
		return err
	}
	if err := localAPIBusBehind(r, n); err != nil {
		return err
	}
	return localAPIRaw(r, n)
}

func localAPIPermissions(r scenarioRun) error {
	n := r.nodes[0]
	if err := cliRootPermission(r, n); err != nil {
		return err
	}
	// Use the same pinned CLI on both daemons to isolate server permissions.
	link := filepath.Join(n.dir, "tailscale")
	if err := os.Remove(link); err != nil {
		return err
	}
	if err := os.Symlink(sys.RefBinary("tailscale"), link); err != nil {
		return err
	}
	for _, operator := range []string{"", "nobody", "missing-subscale-user"} {
		if _, err := n.patchPrefs(r.ctx, `{"OperatorUserSet":true,"OperatorUser":"`+operator+`"}`); err != nil {
			return fmt.Errorf("set operator: %w", err)
		}
		if operator == "" {
			if err := unprivilegedEndpoints(r); err != nil {
				return err
			}
		}
		stdout, stderr, exit, err := n.cliAs(r.ctx, 65534, "down")
		if err != nil {
			return err
		}
		r.record("unprivileged.down", map[string]any{"operator": operator, "exit": exit, "stdout": stdout, "stderr": stderr})
		if (operator == "nobody") != (exit == 0) {
			return fail("operator %q: unprivileged down exit %d, stderr %q", operator, exit, stderr)
		}
	}
	return nil
}

type accessCheck uint8

const (
	headOnly accessCheck = iota
	readAllowed
	writeDenied
)

const (
	suggestExitPath = "suggest-exit-node"
	disableExitPath = "set-use-exit-node-enabled?enabled=false"
)

type localAPIEndpoint struct {
	path   string
	access accessCheck
}

// coreLocalAPIEndpoints lists the HEAD probes in transcript order and marks the
// endpoints also used by the permissions scenario.
func coreLocalAPIEndpoints() []localAPIEndpoint {
	return []localAPIEndpoint{
		{"/", headOnly},
		{"prefs", readAllowed},
		{"status", readAllowed},
		{"check-prefs", writeDenied},
		{"start", writeDenied},
		{"login-interactive", writeDenied},
		{"logout", writeDenied},
		{"profiles/", writeDenied},
		{"profiles/current", writeDenied},
		{"profiles/missing", writeDenied},
		{"reset-auth", writeDenied},
		{suggestExitPath, headOnly},
		{disableExitPath, headOnly},
		{"check-ip-forwarding", readAllowed},
		{"check-udp-gro-forwarding", readAllowed},
		{"watch-ipn-bus?mask=6", readAllowed},
		{"resume-ipn-bus", headOnly},
		{"missing", headOnly},
		{"debug", writeDenied},
		{"debug-rotate-disco-key", writeDenied},
		{"debug-packet-filter-rules", writeDenied},
		{"debug-packet-filter-matches", writeDenied},
		{"dev-set-state-store", writeDenied},
		{"component-debug-logging", writeDenied},
		{"debug-dial-types", writeDenied},
		{"debug-derp-region", writeDenied},
		{"debug-capture", writeDenied},
		{"debug-rejects", headOnly},
		{"debug-log", writeDenied},
		{"debug-portmap", writeDenied},
		{"goroutines", writeDenied},
		{"debug-bus-events", writeDenied},
		{"metrics", writeDenied},
		{"usermetrics", headOnly},
		{"upload-client-metrics", headOnly},
		{"bugreport", headOnly},
		{"logtap", writeDenied},
		{"debug-peer-relay-sessions", headOnly},
	}
}

func localAPIHeadPaths() []string {
	var paths []string
	for _, endpoint := range coreLocalAPIEndpoints() {
		// The reference emits a goroutine dump. Ours has no Go runtime and returns 501.
		if endpoint.path == "goroutines" {
			continue
		}
		paths = append(paths, endpoint.path)
	}
	for _, extra := range [][]string{infoPaths, lockReadPaths, lockWritePaths, lockRecoveryPaths} {
		paths = append(paths, extra...)
	}
	paths = append(paths, "pins", "prefs/service-clients")
	return paths
}

func unprivilegedEndpoints(r scenarioRun) error {
	endpoints := coreLocalAPIEndpoints()
	for _, path := range []string{"pins", "prefs/service-clients"} {
		if _, _, _, err := unprivilegedLocalAPI(r, "desktop", "GET", path); err != nil {
			return err
		}
		if _, _, _, err := unprivilegedLocalAPI(r, "desktop", "POST", path, "{}"); err != nil {
			return err
		}
	}
	for _, endpoint := range endpoints {
		if endpoint.access != writeDenied {
			continue
		}
		for _, method := range []string{"GET", "HEAD", "POST", "PUT", "DELETE"} {
			if err := unprivilegedDenied(r, "localapi", method, endpoint.path, "{}"); err != nil {
				return err
			}
		}
	}
	for _, path := range []string{"dns-osconfig", "dns-query?name=example.com"} {
		if err := unprivilegedDenied(r, "dns", "GET", path); err != nil {
			return err
		}
	}
	for _, endpoint := range endpoints {
		if endpoint.access != readAllowed {
			continue
		}
		stdout, _, exit, err := unprivilegedLocalAPI(r, "read", "HEAD", endpoint.path)
		if err != nil {
			return err
		}
		if exit != 0 || stdout != "" {
			return fail("HEAD %s denied read access or sent a body", endpoint.path)
		}
	}
	if _, _, exit, err := unprivilegedLocalAPI(r, "read", "GET", "debug-rejects"); err != nil {
		return err
	} else if exit != 0 {
		return fail("GET debug-rejects denied read access")
	}
	for _, req := range []struct{ method, path string }{{"POST", disableExitPath}, {"GET", suggestExitPath}, {"POST", suggestExitPath}} {
		if _, _, _, err := unprivilegedLocalAPI(r, "exit", req.method, req.path); err != nil {
			return err
		}
	}
	if _, stderr, exit, err := unprivilegedLocalAPI(r, "read", "POST", "routecheck"); err != nil {
		return err
	} else if exit != 0 {
		return fail("POST routecheck as nobody: %s", stderr)
	}
	for _, path := range append(infoPaths, lockReadPaths...) {
		stdout, stderr, _, err := unprivilegedLocalAPI(r, "info", "HEAD", path)
		if err != nil {
			return err
		}
		if strings.Contains(stderr, "403 Forbidden") || stdout != "" {
			return fail("HEAD %s denied read access or sent a body", path)
		}
	}
	return nil
}

func unprivilegedDenied(r scenarioRun, group, method, path string, body ...string) error {
	_, stderr, exit, err := unprivilegedLocalAPI(r, group, method, path, body...)
	if err != nil {
		return err
	}
	if exit != 1 || !strings.Contains(stderr, "403 Forbidden") {
		return fail("%s %s did not deny write access", method, path)
	}
	return nil
}

func unprivilegedLocalAPI(r scenarioRun, group, method, path string, body ...string) (string, string, int, error) {
	args := append([]string{"debug", "localapi", method, "/localapi/v0/" + path}, body...)
	stdout, stderr, exit, err := r.nodes[0].cliAs(r.ctx, 65534, args...)
	if err != nil {
		return stdout, stderr, exit, err
	}
	observation := map[string]any{"path": path, "exit": exit, "stdout": stdout, "stderr": stderr}
	if group == "localapi" || group == "exit" {
		observation["method"] = method
	}
	r.record("unprivileged."+group, observation)
	return stdout, stderr, exit, nil
}

func localAPIHead(r scenarioRun, n *node) error {
	for _, path := range localAPIHeadPaths() {
		for _, host := range []string{"local-tailscaled.sock", "foreign.invalid"} {
			status, h, err := probeLocalAPIHead(n, path, host)
			if err != nil {
				return err
			}
			length := h["content-length"]
			if host == "local-tailscaled.sock" && (strings.Contains(path, "forwarding") || path == "metrics" || path == "usermetrics") {
				// Forwarding diagnostics differ already on GET. Pin HEAD's
				// framing to that daemon's representation, not its warning text.
				_, body, err := n.localAPIRequest(context.Background(), "GET", "/localapi/v0/"+path, "")
				if err != nil {
					return err
				}
				if length != fmt.Sprint(len(body)) && !(length == "" && len(body) > 2048) {
					return fail("HEAD %s length %s, GET body %d", path, length, len(body))
				}
				if length != "" {
					length = "GET body length"
				}
			}
			r.record(
				"head",
				map[string]any{"path": path, "host": host, "status": strings.TrimSpace(status), "length": length, "encoding": h["transfer-encoding"]},
			)
		}
	}
	return nil
}

func probeLocalAPIHead(n *node, path, host string) (string, map[string]string, error) {
	c, err := n.localAPIClient().raw(context.Background(), net.Dialer{})
	if err != nil {
		return "", nil, err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return "", nil, err
	}
	target := "/localapi/v0/" + path
	if path == "/" {
		target = "/"
	}
	_, err = fmt.Fprintf(c, "HEAD %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target, host)
	if err != nil {
		return "", nil, err
	}
	r := bufio.NewReader(c)
	status, err := r.ReadString('\n')
	if err != nil {
		return "", nil, fmt.Errorf("HEAD %s: %w", path, err)
	}
	h := map[string]string{}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", nil, err
		}
		if line == "\r\n" {
			break
		}
		key, value, _ := strings.Cut(line, ":")
		h[strings.ToLower(key)] = strings.TrimSpace(value)
	}
	if err := c.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		return "", nil, err
	}
	b, readErr := r.ReadByte()
	if readErr == nil {
		return "", nil, fail("HEAD %s sent body byte %q", path, b)
	}
	if e, ok := readErr.(net.Error); readErr != io.EOF && (!ok || !e.Timeout()) {
		return "", nil, readErr
	}
	return status, h, nil
}

// The ipnserver root is readable by any socket client, including a foreign Host.
func cliRootPermission(r scenarioRun, n *node) error {
	for _, host := range []string{"local-tailscaled.sock", "foreign.invalid"} {
		cmd := sys.InNetns(r.ctx, n.netns(), "setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
			"curl", "--silent", "--show-error", "--fail", "--unix-socket", n.socket(),
			"--header", "Host: "+host, "http://local-tailscaled.sock/")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fail("unprivileged root: %v: %s", err, out)
		}
		r.record("unprivileged.root", map[string]any{"host": host, "body": string(out)})
	}
	return nil
}
