// Compare IPN bus session IDs and foreground serve lifetime.

package scenario

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"subscale/harness/sys"
)

func serveWatch(ctx context.Context, s *serveClient) (*http.Response, string, error) {
	res, err := s.client.stream(ctx, "GET", "/localapi/v0/watch-ipn-bus?mask=2", nil, nil, 0)
	if err != nil {
		return nil, "", err
	}
	var initial map[string]any
	if err = json.NewDecoder(res.Body).Decode(&initial); err != nil {
		res.Body.Close()
		return nil, "", err
	}
	id, _ := initial["SessionID"].(string)
	decoded, err := hex.DecodeString(id)
	if err != nil || len(decoded) != 8 {
		res.Body.Close()
		return nil, "", fail("invalid watch session ID: %v", initial)
	}
	initial["SessionID"] = "<session>"
	s.record("serve.watch.initial", initial)
	return res, id, nil
}
func serveForeground(ctx context.Context, s *serveClient) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	watcher, id, err := serveWatch(ctx, s)
	if err != nil {
		return err
	}
	defer watcher.Body.Close()
	fg := fmt.Sprintf(`{"Foreground":{%q:{"TCP":{"8082":{"HTTP":true}}}}}`, id)
	code, body, _, err := s.request(ctx, "POST", fg, "")
	if err != nil || code != 200 {
		return fmt.Errorf("foreground set: %d %s %v", code, body, err)
	}
	code, body, _, err = s.request(ctx, "GET", "", "")
	if err != nil || code != 200 || body != fg {
		return fail("foreground GET: %d %s %v", code, body, err)
	}
	s.record("serve.foreground.active", strings.ReplaceAll(body, id, "<session>"))
	for _, input := range []string{`{"TCP":{"8082":{"HTTP":true}}}`, `{"Foreground":{"unwatched":{"TCP":{"8082":{"HTTP":true}}}}}`} {
		code, body, _, err = s.request(ctx, "POST", input, "")
		if err != nil || code != 500 {
			return fail("foreground conflict: %d %s %v", code, body, err)
		}
		s.record("serve.foreground.conflict", body)
	}
	if _, _, err = s.expect(ctx, "POST", "{}", "", 200); err != nil {
		return err
	}
	if _, err = io.ReadAll(watcher.Body); err != nil {
		return fmt.Errorf("replaced foreground watch did not close: %w", err)
	}
	s.record("serve.watch.replaced", "closed")
	watcher2, id, err := serveWatch(ctx, s)
	if err != nil {
		return err
	}
	fg = fmt.Sprintf(`{"Foreground":{%q:{"TCP":{"8082":{"HTTP":true}}}}}`, id)
	code, body, _, err = s.request(ctx, "POST", fg, "")
	if err != nil || code != 200 {
		watcher2.Body.Close()
		return fail("foreground re-set: %d %s %v", code, body, err)
	}
	watcher2.Body.Close()
	if err = sys.WaitFor(ctx, func() (bool, error) {
		code, body, _, err := s.request(ctx, "GET", "", "")
		return code == 200 && body == "{}", err
	}); err != nil {
		return err
	}
	s.record("serve.watch.disconnected", "foreground removed")
	// An inactive session stays in persisted bytes but reload excludes it from the live view.
	code, body, _, err = s.request(ctx, "POST", `{"Foreground":{"inactive":{"TCP":{"8083":{"HTTP":true}}}}}`, "")
	if err != nil || code != 200 {
		return fail("inactive foreground: %d %s %v", code, body, err)
	}
	if err = s.node.restart(ctx, s.node.impl); err != nil {
		return err
	}
	s.client.transport.CloseIdleConnections()
	if err = sys.WaitFor(ctx, func() (bool, error) {
		code, body, _, err := s.request(ctx, "GET", "", "")
		return code == 200 && body == "{}", err
	}); err != nil {
		return err
	}
	s.record("serve.restart", "inactive foreground removed")
	return nil
}
