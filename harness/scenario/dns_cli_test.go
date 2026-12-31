// Compare both CLIs on the same LocalAPI response after DNS TCP fallback fails.

package scenario

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"subscale/harness/sys"
)

func TestDNSQueryTruncatedTXT(t *testing.T) {
	const name = "oversized-udp.cli.test"
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{Response: true, Truncated: true},
		Questions: []dnsmessage.Question{{
			Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET,
		}},
	}
	dnsCLIReply(&msg, false)
	wire, err := msg.Pack()
	if err != nil || len(wire) <= 4095 {
		t.Fatalf("pack oversized UDP answer: %d bytes, %v", len(wire), err)
	}
	body, err := json.Marshal(struct{ Bytes []byte }{wire[:4095]})
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(t.TempDir(), "dns.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/localapi/v0/dns-query" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	const want = "failed to parse DNS answers: unpacking Answer: TXT record: text: insufficient data for calculated length type\n"
	for _, impl := range []string{"ref", "ours"} {
		bin, err := sys.ImplBinary(impl, "tailscale")
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), bin, "--socket="+socket, "dns", "query", name, "TXT")
		cmd.Args[0] = "tailscale"
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(out) != 0 || stderr.String() != want {
			t.Errorf("%s CLI: exit %v, stdout %q, stderr %q", impl, err, out, &stderr)
		}
	}
}
