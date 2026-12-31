// Connect to the node's LocalAPI socket and make HTTP and wire-level requests.

package scenario

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const localAPIOrigin = "http://local-tailscaled.sock"

type localAPIClient struct {
	socket    string
	transport *http.Transport
}

func newLocalAPIClient(socket string) localAPIClient {
	client := localAPIClient{socket: socket}
	client.transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return client.raw(ctx, net.Dialer{})
	}}
	return client
}

func (n *node) localAPIClient() localAPIClient {
	return newLocalAPIClient(n.socket())
}

// raw opens a socket for probes that control the bytes or connection lifetime.
func (c localAPIClient) raw(ctx context.Context, dialer net.Dialer) (net.Conn, error) {
	return dialer.DialContext(ctx, "unix", c.socket)
}

// stream sends a request and leaves the response body open for the caller.
func (c localAPIClient) stream(ctx context.Context, method, path string, body io.Reader, headers http.Header, timeout time.Duration) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, localAPIOrigin+path, body)
	if err != nil {
		return nil, err
	}
	if headers != nil {
		req.Header = headers
	}
	return (&http.Client{Transport: c.transport, Timeout: timeout}).Do(req)
}

// localAPIRequest sends one request straight to a node's daemon, without either CLI.
func (n *node) localAPIRequest(ctx context.Context, method, path, body string) (int, string, error) {
	return n.localAPIClient().request(ctx, method, path, body)
}

func (c localAPIClient) request(ctx context.Context, method, path, body string) (int, string, error) {
	res, err := c.stream(ctx, method, path, strings.NewReader(body),
		http.Header{"Connection": {"close"}}, 3*time.Second)
	if err != nil {
		return 0, "", err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	return res.StatusCode, string(b), err
}

func init() {
	register(scenarioDef{name: "localapi-permissions", nodes: 1, run: idleRun(localAPIPermissions)},
		scenarioDef{name: "localapi-head", nodes: 1, run: idleRun(localAPIHeadScenario)})
}

func (n *node) patchPrefs(ctx context.Context, patch string) (string, error) {
	code, body, err := n.localAPIRequest(ctx, "PATCH", "/localapi/v0/prefs", patch)
	if err == nil && code != http.StatusOK {
		err = fmt.Errorf("PATCH prefs: %d %s", code, body)
	}
	return body, err
}

// localAPI fetches path straight from a node's daemon, without either CLI.
func (n *node) localAPI(ctx context.Context, path string) (string, error) {
	return n.localRequest(ctx, "GET", path, "")
}

func (n *node) localRequest(ctx context.Context, method, path, data string) (string, error) {
	code, body, err := n.localAPIRequest(ctx, method, path, data)
	if err == nil && code != http.StatusOK {
		err = fmt.Errorf("%s %s: %d %s", method, path, code, http.StatusText(code))
	}
	return body, err
}
