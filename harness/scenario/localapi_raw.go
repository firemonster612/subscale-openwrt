// Compare LocalAPI replies byte for byte for requests the Go client never sends.

package scenario

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	rawDate    = regexp.MustCompile(`Date: [^\r]*`)
	rawSession = regexp.MustCompile(`"SessionID":"[0-9a-f]*"`)
)

// rawRequests are sent as written; each reply is recorded with its Date normalized
// and how the connection ended.
var rawRequests = []struct{ name, request string }{
	{"connect-localapi", "CONNECT /localapi/v0/status HTTP/1.1\r\nHost: local-tailscaled.sock\r\n\r\n"},
	{"connect-authority", "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"},
	{"connect-root", "CONNECT / HTTP/1.1\r\nHost: local-tailscaled.sock\r\n\r\n"},
	// The CLI sends --reason base64-encoded on every request; a long one is not refused.
	{"reason-300", reasonRequest(300)},
	{"reason-2000", reasonRequest(2000)},
	{"reason-100000", reasonRequest(100000)},
	{"reason-invalid", "GET /localapi/v0/missing HTTP/1.1\r\nHost: local-tailscaled.sock\r\nX-Tailscale-Reason: !!!!\r\n\r\n"},
	{"reason-invalid-foreign", "GET /localapi/v0/missing HTTP/1.1\r\nHost: foreign.invalid\r\nX-Tailscale-Reason: !!!!\r\nConnection: close\r\n\r\n"},
	{"reason-invalid-root", "GET / HTTP/1.1\r\nHost: local-tailscaled.sock\r\nX-Tailscale-Reason: !!!!\r\n\r\n"},
	// HTTP/1.0 gets an HTTP/1.0 reply, no chunks (a stream ends at close), and a close.
	{"http10-missing", "GET /localapi/v0/missing HTTP/1.0\r\nHost: local-tailscaled.sock\r\n\r\n"},
	{"http10-foreign", "GET /localapi/v0/missing HTTP/1.0\r\nHost: foreign.invalid\r\n\r\n"},
	{"http10-derpmap", "GET /localapi/v0/derpmap HTTP/1.0\r\nHost: local-tailscaled.sock\r\n\r\n"},
	{"http10-watch", "GET /localapi/v0/watch-ipn-bus?mask=2 HTTP/1.0\r\nHost: local-tailscaled.sock\r\n\r\n"},
	{"http10-root", "GET / HTTP/1.0\r\n\r\n"},
	// whois, ping, status, peer-by-id and user-profile read FormValue: a form body too,
	// and it wins over the query.
	{"form-whois", formRequest("whois", "addr=100.64.0.1")},
	{"form-whois-precedence", formRequest("whois?addr=bad", "addr=100.64.0.1")},
	{"form-ping", formRequest("ping", "ip=100.64.0.9&type=disco")},
	{"form-peer-by-id", formRequest("peer-by-id", "id=99")},
	{"form-status", formRequest("status", "peers=false")},
	{"form-user-profile", formRequest("user-profile", "id=99")},
	// FormValue decodes keys, in a form body and in the query.
	{"form-whois-escaped-key", formRequest("whois", "%61ddr=100.64.0.1")},
	// Every FormValue reader takes a form body, including the bus's mask.
	{"form-watch-ipn-bus", formRequest("watch-ipn-bus", "mask=2")},
	{"query-whois-escaped-key", "GET /localapi/v0/whois?%61ddr=100.64.0.1 HTTP/1.1\r\nHost: local-tailscaled.sock\r\n\r\n"},
	// ipnserver serves GET /server-status, for any Host; outside LocalAPI other paths and
	// methods get its plain 404.
	{"server-status", "GET /server-status HTTP/1.1\r\nHost: local-tailscaled.sock\r\n\r\n"},
	{"server-status-foreign", "GET /server-status?wait=true HTTP/1.1\r\nHost: foreign.invalid\r\n\r\n"},
	{"server-status-head", "HEAD /server-status HTTP/1.1\r\nHost: local-tailscaled.sock\r\n\r\n"},
	{"server-status-post", "POST /server-status HTTP/1.1\r\nHost: local-tailscaled.sock\r\nContent-Length: 0\r\n\r\n"},
	{"other-path", "GET /foo HTTP/1.1\r\nHost: local-tailscaled.sock\r\n\r\n"},
	{"other-path-foreign", "GET /foo HTTP/1.1\r\nHost: foreign.invalid\r\nOrigin: http://x\r\n\r\n"},
	{"user-agent-1500", "GET /localapi/v0/missing HTTP/1.1\r\nHost: local-tailscaled.sock\r\nUser-Agent: " + strings.Repeat("a", 1500) + "\r\n\r\n"},
}

func formRequest(path, body string) string {
	return "POST /localapi/v0/" + path + " HTTP/1.1\r\nHost: local-tailscaled.sock\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
}

func reasonRequest(n int) string {
	reason := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("r", n)))
	return "GET /localapi/v0/missing HTTP/1.1\r\nHost: local-tailscaled.sock\r\nX-Tailscale-Reason: " + reason + "\r\n\r\n"
}

func localAPIRaw(run scenarioRun, n *node) error {
	for _, r := range rawRequests {
		reply, err := rawExchange(n, r.request)
		if err != nil {
			return err
		}
		reply = rawSession.ReplaceAllString(rawDate.ReplaceAllString(reply, "Date: DATE"), `"SessionID":"SESSION"`)
		run.record("raw."+r.name, reply)
	}
	return nil
}

// rawExchange sends request on a new connection and reads until the daemon closes it,
// or until a second passes without data, which it marks <open>.
func rawExchange(n *node, request string) (string, error) {
	c, err := n.localAPIClient().raw(context.Background(), net.Dialer{})
	if err != nil {
		return "", err
	}
	defer c.Close()
	if _, err := io.WriteString(c, request); err != nil {
		return "", err
	}
	var reply []byte
	buf := make([]byte, 4096)
	for {
		if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			return "", err
		}
		k, err := c.Read(buf)
		reply = append(reply, buf[:k]...)
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			return string(reply) + "<open>", nil
		case err == io.EOF:
			return string(reply) + "<EOF>", nil
		case err != nil:
			return string(reply) + "<" + err.Error() + ">", nil
		}
	}
}
