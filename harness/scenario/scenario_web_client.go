// Drive the daemon web client over its tailnet and Quad100 addresses.

package scenario

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
)

const webControlHost = "control.tailscale"

func init() {
	register(scenarioDef{name: "web-client", nodes: 2, setup: webClientControl,
		prepareNode: webClientHosts, run: bodyRun(withAddresses(webClientAPI))})
}

// The reference uses check mode for this exact host, with no explicit port.
func webClientControl(r *scenarioRun) error {
	roots := filepath.Join(r.out, "web-control.pem")
	cert, err := controlListenerCert(roots, webControlHost)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", bridgeIP+":443")
	if err != nil {
		return err
	}
	s := &http.Server{Handler: r.t.control, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	go func() { _ = s.ServeTLS(ln, "", "") }()
	r.t.cleanup = append(r.t.cleanup, func() { _ = s.Close() })
	r.t.url = "https://" + webControlHost
	r.nodeEnv = append(r.nodeEnv, "SSL_CERT_FILE="+roots, "TS_FORCE_NOISE_443=true")
	r.t.control.SSHPolicy = &tailcfg.SSHPolicy{}
	r.t.control.AllNodesSameUser = false
	r.t.control.TagOwners = map[string][]string{"tag:web": nil}
	return nil
}

func webClientHosts(_ *scenarioRun, n *node) error {
	hosts := filepath.Join(n.dir, "web-client-hosts")
	if err := os.WriteFile(hosts, []byte(bridgeIP+" "+webControlHost+"\n"), 0o644); err != nil {
		return err
	}
	n.launcher = []string{"unshare", "--mount", "sh", "-ec", `mount --bind "$1" /etc/hosts; shift; exec "$@"`, "sh", hosts}
	return nil
}

type webClientProbe struct {
	scenarioRun
	base, cookie, origin string
}

func (p webClientProbe) request(ctx context.Context, method, path, data string, headers ...string) (*http.Response, string, error) {
	origin := p.origin
	if origin == "" {
		origin = p.base
	}
	args := []string{"curl", "--silent", "--show-error", "--noproxy", "*", "--max-time", "3",
		"--include", "--raw", "-X", method, "-H", "Origin: " + origin}
	for _, header := range headers {
		args = append(args, "-H", header)
	}
	if p.cookie != "" {
		args = append(args, "-H", "Cookie: "+p.cookie)
	}
	if data != "" {
		args = append(args, "-H", "Content-Type: application/json", "--data", data)
	}
	out, err := sys.InNetns(ctx, p.nodes[0].netns(), append(args, p.base+path)...).Output()
	if err != nil {
		return nil, "", fmt.Errorf("curl %s %s%s: %w", method, p.base, path, err)
	}
	res, err := http.ReadResponse(bufio.NewReader(strings.NewReader(string(out))), nil)
	if err != nil {
		return nil, "", err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	return res, string(body), err
}

func (p webClientProbe) check(method, path, data string, status int) error {
	res, body, err := p.request(p.ctx, method, path, data)
	if err != nil {
		return err
	}
	if res.StatusCode != status {
		return fail("%s %s: want %d, got %d %s", method, path, status, res.StatusCode, body)
	}
	var decoded any
	if json.Unmarshal([]byte(body), &decoded) != nil {
		decoded = body
	}
	p.record(method+" "+path, []any{res.StatusCode, decoded})
	return nil
}

func (p *webClientProbe) authorize() error {
	res, body, err := p.request(p.ctx, "GET", "/api/auth/session/new", "")
	if err != nil {
		return err
	}
	cookies := res.Cookies()
	if res.StatusCode != 200 || len(cookies) != 1 || cookies[0].Name != "TS-Web-Session" ||
		!cookies[0].HttpOnly || cookies[0].Path != "/" || cookies[0].SameSite != http.SameSiteStrictMode ||
		!strings.Contains(body, "https://control.tailscale/test-web-auth") {
		return fail("new web session: %d %s", res.StatusCode, body)
	}
	p.cookie = cookies[0].Name + "=" + cookies[0].Value
	p.record("session.new", "received check-mode auth URL and session cookie")
	if err := p.check("GET", "/api/auth/session/wait", "", 200); err != nil {
		return err
	}
	res, body, err = p.request(p.ctx, "GET", "/api/auth", "")
	if err != nil || res.StatusCode != 200 || !strings.Contains(body, `"authorized":true`) {
		return fail("authorized session: %v %s", err, body)
	}
	return p.check("GET", "/api/auth", "", 200)
}

func webClientAPI(r scenarioRun) error {
	n := r.nodes[0]
	p := webClientProbe{scenarioRun: r, base: "http://" + r.addresses[0] + ":5252"}
	quad := webClientProbe{scenarioRun: r, base: "http://100.100.100.100"}
	if err := quad.check("GET", "/api/auth", "", 200); err != nil {
		return err
	}
	if err := p.waitListener(false); err != nil {
		return err
	}
	if err := webLoginCLI(r, p); err != nil {
		return err
	}
	if _, err := r.command(n, "set", "--webclient=true"); err != nil {
		return err
	}
	if err := p.waitListener(true); err != nil {
		return err
	}
	if err := p.check("GET", "/api/auth/session/wait", "", 401); err != nil {
		return err
	}
	if err := quad.checkSlowAssets(); err != nil {
		return err
	}
	if err := quad.checkAssets(true); err != nil {
		return err
	}
	if err := p.checkMetrics(); err != nil {
		return err
	}
	if err := p.check("GET", "/api/data", "", 200); err != nil {
		return err
	}
	if err := p.check("POST", "/api/routes", `{}`, 401); err != nil {
		return err
	}
	if err := p.authorize(); err != nil {
		return err
	}
	if err := p.checkRoutes(); err != nil {
		return err
	}
	if err := p.checkRemote(); err != nil {
		return err
	}
	key, err := n.nodeKey(r.ctx)
	if err != nil {
		return err
	}
	r.t.control.SetNodeCapMap(key, tailcfg.NodeCapMap{"disable-web-client": nil})
	if err := p.waitListener(false); err != nil {
		return err
	}
	if err := quad.check("GET", "/", "", 200); err != nil {
		return err
	}
	r.t.control.SetNodeCapMap(key, nil)
	if err := p.waitListener(true); err != nil {
		return err
	}
	if err := p.check("GET", "/api/auth/session/wait", "", 401); err != nil {
		return err
	}
	if err := p.authorize(); err != nil {
		return err
	}
	// Logout can remove the listener's address before curl gets the reply.
	res, body, requestErr := p.request(r.ctx, "POST", "/api/local/v0/logout", "")
	if requestErr == nil {
		if res.StatusCode != 204 {
			return fail("web logout: %d %s", res.StatusCode, body)
		}
		if err := webSecurityHeaders(res, true); err != nil {
			return err
		}
	}
	if err := waitPeers(r.ctx, n, 12*time.Second, "logout", func(s nodeStatus) bool {
		return s.BackendState == "NeedsLogin"
	}); err != nil {
		return err
	}
	r.record("POST /api/local/v0/logout", "NeedsLogin")
	return nil
}

func (p webClientProbe) checkRoutes() error {
	foreign := p
	foreign.origin = "http://other.test"
	if err := foreign.check("POST", "/api/routes", `{}`, 403); err != nil {
		return err
	}
	for _, step := range []struct {
		method, path, body string
		status             int
	}{
		{"POST", "/api/up", `{}`, 404}, // /api/up is a login-mode route.
		{"GET", "/api/exit-nodes", "", 200},
		{"POST", "/api/device-details-click", "", 200},
		{"POST", "/api/routes", `{"SetRoutes":true,"UseExitNode":{}}`, 500},
		{"POST", "/api/routes", `{"SetExitNode":true,"AdvertiseRoutes":[42]}`, 500},
		{"POST", "/api/routes", `{"SetRoutes":true,"AdvertiseRoutes":["192.0.2.0/24"]}`, 200},
		{"GET", "/api/data", "", 200},
		{"PATCH", "/api/local/v0/prefs", `{"RunSSHSet":true,"RunSSH":true}`, 200},
		{"GET", "/api/data", "", 200},
		{"GET", "/api/local/v0/update/check", "", 200},
		{"POST", "/api/local/v0/update/check", "", 405},
		{"POST", "/api/local/v0/update/progress", "", 405},
		{"POST", "/api/local/v0/upload-client-metrics", `[]`, 200},
		{"GET", "/api/local/v0/status", "", 404},
	} {
		if err := p.check(step.method, step.path, step.body, step.status); err != nil {
			return err
		}
	}
	return nil
}

func (p webClientProbe) checkRemote() error {
	remote := p
	remote.base = "http://" + p.addresses[1] + ":5252"
	remote.cookie = ""
	n := p.nodes[1]
	if _, err := p.command(n, "set", "--webclient=true"); err != nil {
		return err
	}
	if err := remote.waitListener(true); err != nil {
		return err
	}
	if err := remote.check("GET", "/api/auth/session/new", "", 401); err != nil {
		return err
	}

	if _, err := p.command(n, n.upArgs(p.t.url, 20*time.Second, "--advertise-tags=tag:web")...); err != nil {
		return err
	}
	if _, err := p.command(n, "set", "--webclient=true"); err != nil {
		return err
	}
	grants := tailcfg.PeerCapMap{peercap.WebUI: {`{"canEdit":["SSH","subnets"]}`}}
	p.t.control.SetGlobalAppCaps(grants)
	if err := remote.awaitAuth(200, `"subnets":true`); err != nil {
		return err
	}
	remote.cookie = p.cookie
	if err := remote.check("GET", "/api/auth/session/wait", "", 401); err != nil {
		return err
	}
	remote.cookie = ""
	if err := remote.authorize(); err != nil {
		return err
	}

	remote.cookie = ""
	grants = tailcfg.PeerCapMap{peercap.WebUI: {`{"canEdit":["ssh"]}`, `{"canEdit":{"bad":"*"}}`}}
	p.t.control.SetGlobalAppCaps(grants)
	if err := remote.awaitAuth(500, "no-browser-session"); err != nil {
		return err
	}
	return remote.check("GET", "/api/auth", "", 500)
}

func (p webClientProbe) awaitAuth(status int, fragment string) error {
	ctx, cancel := context.WithTimeout(p.ctx, 12*time.Second)
	defer cancel()
	err := sys.WaitFor(ctx, func() (bool, error) {
		res, body, err := p.request(ctx, "GET", "/api/auth", "")
		return err == nil && res.StatusCode == status && strings.Contains(body, fragment), nil
	})
	if err != nil {
		return fmt.Errorf("web auth on %s did not reach %d with %q: %w", p.base, status, fragment, err)
	}
	return nil
}

func (p webClientProbe) checkMetrics() error {
	for _, method := range []string{"GET", "POST"} {
		res, body, err := p.request(p.ctx, method, "/metrics", "")
		if err != nil {
			return err
		}
		const mime = "text/plain;version=0.0.4;charset=utf-8"
		if res.StatusCode != 200 || res.Header.Get("Content-Type") != mime || body == "" {
			return fail("%s /metrics returned %d, Content-Type %q", method, res.StatusCode,
				res.Header.Get("Content-Type"))
		}
		p.record(method+" /metrics", mime)
	}
	return nil
}

func webSecurityHeaders(res *http.Response, want bool) error {
	for _, field := range []string{"Content-Security-Policy", "Cross-Origin-Resource-Policy", "X-Frame-Options"} {
		if (res.Header.Get(field) != "") != want {
			return fail("web response %d, unexpected %s value %q", res.StatusCode, field, res.Header.Get(field))
		}
	}
	return nil
}

func (p webClientProbe) waitListener(up bool) error {
	ctx, cancel := context.WithTimeout(p.ctx, 12*time.Second)
	defer cancel()
	err := sys.WaitFor(ctx, func() (bool, error) {
		res, _, err := p.request(ctx, "GET", "/ok", "")
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if up {
			if err != nil || res.StatusCode != 204 {
				return false, nil
			}
			return true, webSecurityHeaders(res, false)
		}
		return err != nil, nil
	})
	if err != nil {
		return fmt.Errorf("web listener %s did not reach listening=%t: %w", p.base, up, err)
	}
	p.record("port5252.listening", up)
	return nil
}
