// Check upload backpressure across fragmented HTTP chunk framing.

package scenario

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "taildrop-framing", nodes: 2, run: bodyRun(withAddresses(taildropFraming))})
}

func taildropFraming(r scenarioRun) error {
	nodes := r.nodes
	sender, receiver := nodes[0], nodes[1]
	var targets []struct{ Node struct{ StableID string } }
	if err := sys.WaitFor(r.ctx, func() (bool, error) {
		status, body, err := sender.localAPIRequest(r.ctx, "GET", "/localapi/v0/file-targets", "")
		if err != nil || status != http.StatusOK {
			return false, err
		}
		if err := json.Unmarshal([]byte(body), &targets); err != nil {
			return false, err
		}
		return len(targets) == 1, nil
	}); err != nil {
		return err
	}
	c, err := sender.localAPIClient().raw(r.ctx, net.Dialer{})
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	header := fmt.Sprintf(
		"PUT /localapi/v0/file-put/%s/split.txt HTTP/1.1\r\nHost: local-tailscaled.sock\r\nTransfer-Encoding: chunked\r\n\r\n",
		targets[0].Node.StableID,
	)
	// Tailscale v1.104.7 accepts arbitrary fragmentation of HTTP chunk syntax.
	for _, part := range []string{header, "5\r", "\nhello\r\n", "0\r", "\n\r\n"} {
		if _, err := io.WriteString(c, part); err != nil {
			return err
		}
		select {
		case <-r.ctx.Done():
			return r.ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return fmt.Errorf("fragmented upload response: %w", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		return fail("fragmented upload: %d: %s", res.StatusCode, body)
	}
	request := fmt.Sprintf(
		"PUT /localapi/v0/file-put/%s/keepalive.txt HTTP/1.1\r\nHost: local-tailscaled.sock\r\nContent-Length: 1\r\n\r\nx",
		targets[0].Node.StableID,
	)
	if _, err := io.WriteString(c, request); err != nil {
		return err
	}
	fixed, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return fmt.Errorf("fixed-length upload: %w", err)
	}
	defer fixed.Body.Close()
	if fixed.StatusCode != http.StatusOK {
		return fail("fixed-length upload: %d", fixed.StatusCode)
	}
	if _, err := io.Copy(io.Discard, fixed.Body); err != nil {
		return err
	}
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: close\r\n\r\n"); err != nil {
		return err
	}
	next, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return fmt.Errorf("request after upload: %w", err)
	}
	defer next.Body.Close()
	if next.StatusCode != http.StatusOK {
		return fail("request after upload: %d", next.StatusCode)
	}
	if _, err := io.Copy(io.Discard, next.Body); err != nil {
		return err
	}
	status, text, err := receiver.localAPIRequest(r.ctx, "GET", "/localapi/v0/files/split.txt", "")
	if err != nil {
		return err
	}
	if status != http.StatusOK || text != "hello" {
		return fail("fragmented file: %d %q", status, text)
	}
	r.record("fragmented-upload", "hello")
	return nil
}
