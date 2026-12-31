// Exercise remote Taildrop replies through control's c2n endpoint.

package scenario

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"subscale/harness/sys"
)

const remoteLocalAPI = "/remoteapi/localapi/v0/"

func remoteCase(name, method, endpoint string) c2nCase {
	return c2nCase{name: name, method: method, target: remoteLocalAPI + endpoint, host: "local-tailscaled.sock"}
}

func remotePost(name, endpoint, body string) c2nCase {
	c := remoteCase(name, "POST", endpoint)
	c.body = body
	return c
}

func c2nRemoteFiles(r scenarioRun, n *node, k key.NodePublic) error {
	wait := remoteCase("remote-files-deadline", "GET", "files/?waitsec=30")
	wait.timeout = "200ms"
	resp, err := c2nSend(r.ctx, r.t, k, wait)
	if err != nil {
		return err
	}
	if resp["status"] != 200 || resp["body"] != "null\n" {
		return fmt.Errorf("remote files deadline: %v", resp)
	}
	r.record("c2n."+wait.name, resp)
	if err := c2nTrailingRequest(r, k); err != nil {
		return err
	}

	sender := r.nodes[1]
	receiver := r.t.control.Node(k).Addresses[0].Addr().String()
	if err := sys.WaitFor(r.ctx, func() (bool, error) {
		out, _, code, err := sender.cli(r.ctx, "file", "cp", "--targets")
		return code == 0 && strings.Contains(out, receiver), err
	}); err != nil {
		return err
	}
	const name = "report%20final"
	data := bytes.Repeat([]byte("remote Taildrop reply\n"), 250000)
	path := filepath.Join(sender.dir, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		return err
	}
	if _, err := taildropCLI(r.ctx, sender, "", "file", "cp", path, receiver+":"); err != nil {
		return err
	}
	req := remoteCase("remote-files-large-escaped", "GET", "files/report%2520final")
	resp, err = c2nSend(r.ctx, r.t, k, req)
	if err != nil {
		return err
	}
	body := resp["body"].(string)
	if resp["status"] != 200 || len(body) != len(data) || sha256.Sum256([]byte(body)) != sha256.Sum256(data) {
		return fmt.Errorf("remote file download: status %v, got %d of %d bytes", resp["status"], len(body), len(data))
	}
	resp["body"] = fmt.Sprintf("%d bytes, sha256 %x", len(body), sha256.Sum256(data))
	r.record("c2n."+req.name, resp)
	return nil
}

func c2nTrailingRequest(r scenarioRun, k key.NodePublic) error {
	const token = "c2n-trailing"
	sink := r.t.control.PingSink(token)
	// The second request begins after the LocalAPI reader's first batch.
	payload := "GET " + remoteLocalAPI + "files/ HTTP/1.1\r\nHost: local-tailscaled.sock\r\n" +
		strings.Repeat("X-Pad: "+strings.Repeat("x", 450)+"\r\n", 9) + "\r\n" +
		"GET " + remoteLocalAPI + "prefs HTTP/1.1\r\nHost: local-tailscaled.sock\r\n\r\n"
	if !r.t.control.AddPingRequest(k, &tailcfg.PingRequest{
		URL: "https://unused/ping-sink/" + token, URLIsNoise: true, Types: "c2n", Payload: []byte(payload),
	}) {
		return fmt.Errorf("c2n trailing request: node not connected")
	}
	select {
	case reply := <-sink:
		res, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(reply.Body)), nil)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != 200 || string(body) != "null\n" {
			return fmt.Errorf("c2n trailing request: status %d, body %q, error %v", res.StatusCode, body, err)
		}
		r.record("c2n.remote-trailing", res.StatusCode)
		return nil
	case <-time.After(10 * time.Second):
		return fmt.Errorf("c2n trailing request timed out")
	case <-r.ctx.Done():
		return r.ctx.Err()
	}
}
