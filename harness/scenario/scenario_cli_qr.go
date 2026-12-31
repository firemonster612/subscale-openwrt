// Compare login QR output with the reference CLI against the same pending login URL.

package scenario

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image/png"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "cli-qr", nodes: 1, setup: func(r *scenarioRun) error {
		r.t.control.RequireAuth = true
		return nil
	}, run: idleRun(cliQR)})
}

func cliQR(r scenarioRun) error {
	n := r.nodes[0]
	args := n.upArgs(r.t.url, 3*time.Second)
	_, stderr, code, err := n.cli(r.ctx, args...)
	if err != nil || code != 1 || !strings.Contains(stderr, "To authenticate, visit:") {
		return fail("prime pending QR login: exit=%d err=%v stderr=%s", code, err, stderr)
	}
	n, closeProxy, err := qrPendingProxy(n)
	if err != nil {
		return err
	}
	defer closeProxy()
	ref, err := sys.ImplBinary("ref", "tailscale")
	if err != nil {
		return err
	}
	for _, flags := range [][]string{{"--qr"}, {"--qr", "--qr-format=ascii"}, {"--qr", "--qr-format=large"},
		{"--qr", "--qr-format=small"}, {"--json"}, {"--json", "--qr"}} {
		call := append(append([]string{}, args...), flags...)
		stdout, stderr, code, err := n.cli(r.ctx, call...)
		if err != nil {
			return err
		}
		cmd := sys.InNetns(r.ctx, n.netns(), append([]string{ref}, n.cliArgs(call...)...)...)
		var refOut, refErr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &refOut, &refErr
		refCode, err := processExitCode(cmd.Run())
		if err != nil {
			return err
		}
		if !strings.Contains(stderr, "flag provided but not defined") &&
			!strings.Contains(stdout, "AuthURL") && !strings.Contains(stderr, "##") &&
			!strings.Contains(stderr, "█") {
			return fail("QR %v produced no login output: stdout=%q stderr=%q", flags, stdout, stderr)
		}
		actual, expected := stdout, refOut.String()
		if strings.Contains(strings.Join(flags, " "), "--json") && strings.Contains(stdout, "AuthURL") {
			actual, err = qrJSONPixels(actual)
			if err != nil {
				return err
			}
			expected, err = qrJSONPixels(expected)
			if err != nil {
				return err
			}
		}
		if code != refCode || stderr != refErr.String() || actual != expected {
			return fail("QR %v differs: exit=%d/%d stdout=%q/%q stderr=%q/%q", flags, code, refCode, actual, expected, stderr, refErr.String())
		}
		r.record("cli.qr", map[string]any{"flags": flags, "exit": code, "same-url-reference-parity": true})
	}
	return nil
}

// Compare decoded PNG pixels and dimensions, allowing different deflate implementations.
func qrJSONPixels(text string) (string, error) {
	start := strings.IndexByte(text, '{')
	if start < 0 {
		return "", fail("missing login JSON: %q", text)
	}
	dec := json.NewDecoder(strings.NewReader(text[start:]))
	var output strings.Builder
	output.WriteString(text[:start])
	for dec.More() {
		var value map[string]any
		if err := dec.Decode(&value); err != nil {
			return "", err
		}
		if data, ok := value["QR"].(string); ok {
			raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(data, "data:image/png;base64,"))
			if err != nil {
				return "", err
			}
			img, err := png.Decode(bytes.NewReader(raw))
			if err != nil {
				return "", err
			}
			if img.Bounds().Dx() != 128 || img.Bounds().Dy() != 128 {
				return "", fail("QR PNG dimensions: %v", img.Bounds())
			}
			hash := sha256.New()
			for y := 0; y < 128; y++ {
				for x := 0; x < 128; x++ {
					r, g, b, a := img.At(x, y).RGBA()
					hash.Write([]byte{byte(r >> 8), byte(g >> 8), byte(b >> 8), byte(a >> 8)})
				}
			}
			value["QR"] = fmt.Sprintf("128x128:%x", hash.Sum(nil))
		}
		output.WriteString(jsonText(value))
	}
	return output.String(), nil
}

// Keep the real control server's pending URL stable while each CLI starts its watch.
func qrPendingProxy(n *node) (*node, func(), error) {
	mock := *n
	mock.dir = filepath.Join(n.dir, "qr-pending")
	if err := os.Mkdir(mock.dir, 0o755); err != nil {
		return nil, nil, err
	}
	if err := os.Symlink(filepath.Join(n.dir, "tailscale"), filepath.Join(mock.dir, "tailscale")); err != nil {
		return nil, nil, err
	}
	listener, err := net.Listen("unix", mock.socket())
	if err != nil {
		return nil, nil, err
	}
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: "local-tailscaled.sock"})
	transport := n.localAPIClient().transport
	proxy.Transport, proxy.FlushInterval = transport, -1
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && (r.URL.Path == "/localapi/v0/start" || r.URL.Path == "/localapi/v0/login-interactive") {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/localapi/v0/watch-ipn-bus" {
			query := r.URL.Query()
			query.Set("mask", "2")
			r.URL.RawQuery = query.Encode()
		}
		proxy.ServeHTTP(w, r)
	})}
	go func() { _ = server.Serve(listener) }()
	return &mock, func() { server.Close(); transport.CloseIdleConnections() }, nil
}
