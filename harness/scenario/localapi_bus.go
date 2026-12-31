// Exercise an IPN bus watcher that falls behind: closed with a last error, or suspended and resumed.

package scenario

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"
)

// localAPIBusBehind fills a watcher that does not read with debug notifications, then
// records how its body ends and, for a suspended watcher, what resuming it sends.
func localAPIBusBehind(r scenarioRun, n *node) error {
	for _, mask := range []string{"0", "524290"} { // plain; NotifySuspendWhenBehind|NotifyInitialState
		if err := busBehind(r, n, mask); err != nil {
			return err
		}
	}
	code, body, err := n.localAPIRequest(r.ctx, "POST", "/localapi/v0/resume-ipn-bus?session=missing", "")
	if err != nil {
		return err
	}
	r.record("bus.resume-missing", localAPICode{Code: code, Body: body})
	return nil
}

func busBehind(run scenarioRun, n *node, mask string) error {
	dialer := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if e := c.Control(func(fd uintptr) {
			err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096)
		}); e != nil {
			return e
		}
		return err
	}}
	c, err := n.localAPIClient().raw(run.ctx, dialer)
	if err != nil {
		return err
	}
	defer c.Close()
	req, err := http.NewRequest("GET", localAPIOrigin+"/localapi/v0/watch-ipn-bus?mask="+mask, nil)
	if err != nil {
		return err
	}
	if err := req.Write(c); err != nil {
		return err
	}
	// Both daemons send the response head when the subscription is installed.
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	r := bufio.NewReader(c)
	res, err := http.ReadResponse(r, req)
	if err != nil {
		return err
	}
	body := `{"ErrMessage":"` + strings.Repeat("x", 1500) + `"}`
	for i := 0; i < 1200; i++ {
		if _, _, err := n.localAPIRequest(run.ctx, "POST", "/localapi/v0/debug?action=notify", body); err != nil {
			return err
		}
	}
	lines := json.NewDecoder(res.Body)
	suspended := func(n json.RawMessage) bool { return strings.Contains(string(n), `"Suspended":true`) }
	first, last, end := busRead(c, lines, suspended)
	run.record("bus.behind-"+mask, map[string]any{"status": res.StatusCode, "last": last, "end": end})
	if mask == "0" {
		return nil
	}
	var initial struct{ SessionID string }
	if err := json.Unmarshal(first, &initial); err != nil {
		return err
	}
	code, text, err := n.localAPIRequest(run.ctx, "POST", "/localapi/v0/resume-ipn-bus?session="+initial.SessionID, "")
	if err != nil {
		return err
	}
	_, last, end = busRead(c, lines, func(json.RawMessage) bool { return true })
	run.record("bus.resumed", map[string]any{"code": code, "body": text, "last": strings.ReplaceAll(string(last), initial.SessionID, "SESSION"), "end": end})
	return nil
}

// busRead decodes notifications until stop accepts one, the body ends, or five seconds
// pass without one, returning the first and last and how reading ended.
func busRead(c net.Conn, lines *json.Decoder, stop func(json.RawMessage) bool) (first, last json.RawMessage, end string) {
	for {
		if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return first, last, err.Error()
		}
		var n json.RawMessage
		err := lines.Decode(&n)
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			return first, last, "timeout"
		case err == io.EOF:
			return first, last, "end of body"
		case err != nil:
			return first, last, "error: " + err.Error()
		}
		if first == nil {
			first = n
		}
		last = n
		if stop(n) {
			return first, last, "stopped"
		}
	}
}
