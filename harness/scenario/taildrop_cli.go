// Exercise CLI behavior with deterministic LocalAPI responses and a real terminal.

package scenario

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"subscale/harness/sys"
)

type taildropCLIProbe struct {
	run    scenarioRun
	node   *node
	socket string
	dir    string
}

func taildropCLIProbes(r scenarioRun) error {
	if err := taildropProbeHosts(); err != nil {
		return err
	}
	for _, n := range r.nodes {
		p := taildropCLIProbe{
			run: r, node: n, socket: filepath.Join(n.dir, "file.sock"), dir: filepath.Join(n.dir, "downloads"),
		}
		if err := p.send(); err != nil {
			return err
		}
		if err := p.receive(); err != nil {
			return err
		}
	}
	return nil
}

func (p taildropCLIProbe) serve(handler http.HandlerFunc) (func(), error) {
	ln, err := net.Listen("unix", p.socket)
	if err != nil {
		return nil, err
	}
	s := &http.Server{Handler: handler, BaseContext: func(net.Listener) context.Context { return p.run.ctx }}
	go func() { _ = s.Serve(ln) }()
	return func() { _ = s.Close() }, nil
}

var taildropRate = regexp.MustCompile(`[0-9]+\.[0-9]+(?:[KMGT]i)?B/s`)
var taildropDate = regexp.MustCompile(`\b[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} `)

func (p taildropCLIProbe) command(ctx context.Context, terminal bool, args ...string) *exec.Cmd {
	argv := append([]string{"--socket=" + p.socket, "file"}, args...)
	if !terminal {
		return sys.InNetns(ctx, p.node.netns(), append([]string{filepath.Join(p.node.dir, "tailscale")}, argv...)...)
	}
	// script gives the command a PTY and propagates its exit code.
	full := append([]string{filepath.Join(p.node.dir, "tailscale")}, argv...)
	for i, arg := range full {
		full[i] = "'" + strings.ReplaceAll(arg, "'", "'\"'\"'") + "'"
	}
	// Keep stderr on the terminal while stdout is redirected.
	return exec.CommandContext(ctx, "script", "-qec", "exec "+strings.Join(full, " ")+" > /dev/null", "/dev/null")
}

func (p taildropCLIProbe) record(label string, cmd *exec.Cmd, input string) error {
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr, cmd.Stdin = &stdout, &stderr, strings.NewReader(input)
	code, err := processExitCode(cmd.Run())
	if err != nil {
		return err
	}
	normalize := func(s string) string {
		s = strings.ReplaceAll(s, "\r\n", "\n")
		s = strings.ReplaceAll(s, p.dir, "<downloads>")
		s = taildropDate.ReplaceAllString(s, "<date> ")
		if label == "ambiguous-name" {
			// The reference picks the first matching peer in Go map order.
			s = strings.NewReplacer("100.99.1.2/peer-id", "<matching-peer>", "100.99.1.9/other-id", "<matching-peer>").Replace(s)
		}
		return taildropRate.ReplaceAllString(s, "<rate>")
	}
	if label == "progress-ticks" {
		const clear = "\r\x1b[K"
		frames := strings.Split(stdout.String(), clear)
		p.run.record(fmt.Sprintf("node%d.file.periodic-refresh", p.node.index), len(frames) >= 4)
		stdout.Reset()
		stdout.WriteString(frames[0])
		for i, frame := range frames[1:] {
			if i == 0 || frame != frames[i] {
				stdout.WriteString(clear + frame)
			}
		}
	}
	p.run.record(fmt.Sprintf("node%d.file.%s", p.node.index, label), cliResult{
		Exit: code, Stdout: normalize(stdout.String()), Stderr: normalize(stderr.String()),
	})
	return nil
}

const taildropPeerKey = "nodekey:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

const taildropProbePeer = `{"ID":"peer-id","DNSName":"peer.example.ts.net.","HostName":"host","TailscaleIPs":["100.99.1.2","fd7a:115c:a1e0::1234"],"Online":%t,"TaildropTarget":%d}`

type taildropSendCase struct {
	label, target, interval, input string
	terminal, online               bool
	eligibility                    int
	delay                          time.Duration
}

func (p taildropCLIProbe) send() error {
	for _, tc := range []taildropSendCase{
		{"stdin-mime", "pEeR", "0", "\x89PNG\r\n\x1a\n", false, true, 1, 0},
		{"stdin-limit", "100.99.1.2", "0", strings.Repeat("x", 4<<20) + "tail", false, true, 1, 0},
		{"full-name", "peer.example.ts.net.", "0", "text", false, true, 1, 0},
		{"magicdns-lookup", "peer.example.ts.net", "0", "text", false, true, 1, 0},
		{"ambiguous-name", "peer", "0", "text", false, true, 1, 0},
		{"ipv6", "[fd7a:115c:a1e0:0::1234]", "0", "text", false, true, 1, 0},
		{"bare-ipv6", "fd7a:115c:a1e0::1234", "0", "", false, true, 1, 0},
		{"scoped-ipv6", "[fd7a:115c:a1e0::1234%eth0]", "0", "", false, true, 1, 0},
		{"mapped-ipv6", "[::ffff:100.99.1.2]", "0", "", false, true, 1, 0},
		{"bracketed-ipv4", "[100.99.1.2]", "0", "", false, true, 1, 0},
		{"unknown-tailnet", "100.99.1.3", "0", "", false, true, 1, 0},
		{"outside-tailnet", "192.0.2.1", "0", "", false, true, 1, 0},
		{"unknown-name", "does not exist", "0", "", false, true, 1, 0},
		{"ineligible", "100.99.1.2", "0", "", false, true, 8, 0},
		{"no-capability", "100.99.1.2", "0", "", false, true, 4, 0},
		{"push-error", "100.99.1.2", "0", "", false, true, 1, 0},
		{"progress", "100.99.1.2", "10s", "", true, true, 1, 100 * time.Millisecond},
		{"progress-ticks", "100.99.1.2", "50ms", "", true, true, 1, 500 * time.Millisecond},
		{"pipe-no-progress", "100.99.1.2", "10ms", "text", false, true, 1, 100 * time.Millisecond},
		{"no-progress", "100.99.1.2", "-1s", "", true, true, 1, 0},
		{"offline", "100.99.1.2", "0", "", false, false, 5, 3200 * time.Millisecond},
		{"progress-disarms-warning", "100.99.1.2", "0", "text", false, true, 1, 3200 * time.Millisecond},
		{"unresponsive", "100.99.1.2", "0", "", false, true, 1, 3200 * time.Millisecond},
	} {
		if err := p.sendCase(tc); err != nil {
			return err
		}
	}
	return p.targets()
}

func (p taildropCLIProbe) sendCase(tc taildropSendCase) error {
	uploads := make(chan string, 1)
	pushed := make(chan struct{})
	stop, err := p.serve(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/localapi/v0/status":
			writeTaildropStatus(w, tc)
		case r.URL.Path == "/localapi/v0/file-targets":
			if tc.label == "magicdns-lookup" || tc.label == "ambiguous-name" {
				io.WriteString(w, "[]")
				return
			}
			io.WriteString(w, `[{"Node":{"StableID":"peer-id","Name":"peer.example.ts.net.",
				"ComputedName":"peer","Addresses":["100.99.1.2/32","fd7a:115c:a1e0::1234/128"]}}]`)
		case r.URL.Path == "/localapi/v0/watch-ipn-bus":
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			if tc.label == "progress-disarms-warning" {
				select {
				case <-pushed:
					const update = "{\"OutgoingFiles\":[{\"PeerID\":\"peer-id\",\"Name\":\"stdin.txt\",\"Sent\":2}]}\n"
					io.WriteString(w, update)
					w.(http.Flusher).Flush()
				case <-r.Context().Done():
				}
			}
			<-r.Context().Done()
		case strings.HasPrefix(r.URL.Path, "/localapi/v0/file-put/"):
			data, _ := io.ReadAll(r.Body)
			uploads <- fmt.Sprintf("%s:%x", filepath.Base(r.URL.Path), sha256.Sum256(data))
			close(pushed)
			if tc.label == "push-error" {
				http.Error(w, "upload rejected", 500)
				return
			}
			select {
			case <-time.After(tc.delay):
			case <-r.Context().Done():
			}
		default:
			http.NotFound(w, r)
		}
	})
	if err != nil {
		return err
	}
	defer stop()
	source := "-"
	if tc.terminal {
		source = filepath.Join(p.node.dir, "progress.txt")
		if err := os.WriteFile(source, []byte("abcd"), 0600); err != nil {
			return err
		}
	}
	cmd := p.command(p.run.ctx, tc.terminal, "cp", "--verbose", "--update-interval="+tc.interval, source, tc.target+":")
	if err := p.record(tc.label, cmd, tc.input); err != nil {
		return err
	}
	select {
	case upload := <-uploads:
		p.run.record(fmt.Sprintf("node%d.file.%s.upload", p.node.index, tc.label), upload)
	default:
	}
	return nil
}

func writeTaildropStatus(w http.ResponseWriter, tc taildropSendCase) {
	first := fmt.Sprintf(taildropProbePeer, tc.online, tc.eligibility)
	fmt.Fprintf(w, `{"Self":{},"MagicDNSSuffix":"example.ts.net","Peer":{%q:%s`, taildropPeerKey, first)
	if tc.label == "ambiguous-name" {
		second := strings.NewReplacer("peer-id", "other-id", "100.99.1.2", "100.99.1.9").Replace(first)
		fmt.Fprintf(w, ",%q:%s", strings.ReplaceAll(taildropPeerKey, "01", "10"), second)
	}
	io.WriteString(w, "}}")
}

func taildropProbeHosts() error {
	// The scenario worker has its own /etc. Keep the name resolution fixture
	// local while exercising the CLI's OS resolver fallback.
	f, err := os.OpenFile("/etc/hosts", os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.WriteString(f, "\n100.99.1.2 peer.example.ts.net\n")
	return err
}

func (p taildropCLIProbe) targets() error {
	stop, err := p.serve(func(w http.ResponseWriter, _ *http.Request) {
		lastSeen := time.Now().Add(-90 * time.Minute).UTC().Format(time.RFC3339)
		fmt.Fprintf(w, `[{"Node":{"ComputedName":"offline-peer","Addresses":["100.99.1.2/32"],"Online":false,"LastSeen":%q}},
			{"Node":{"ComputedName":"unknown-peer","Addresses":["100.99.1.3/32"],"Online":null}}]`, lastSeen)
	})
	if err != nil {
		return err
	}
	defer stop()
	return p.record("targets", p.command(p.run.ctx, false, "cp", "--targets"), "")
}

func (p taildropCLIProbe) receive() error {
	for _, label := range []string{"list-error", "open-error", "chunked", "short-download", "delete-error", "wipe-error", "wait-refetch", "overwrite-dir"} {
		if err := p.receiveCase(label); err != nil {
			return err
		}
	}
	return p.receiveLoop()
}

func (p taildropCLIProbe) receiveCase(label string) error {
	var arrived atomic.Bool
	stop, err := p.serve(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/files/") {
			if label == "list-error" {
				http.Error(w, "inbox unavailable", 500)
				return
			}
			if label == "wait-refetch" {
				if r.URL.Query().Get("waitsec") == "3600" {
					arrived.Store(true)
					io.WriteString(w, `[{"Name":"stale.txt","Size":5}]`)
					return
				}
				if !arrived.Load() {
					io.WriteString(w, "null")
					return
				}
			}
			fmt.Fprintf(w, `[{"Name":%q,"Size":99}]`, label+".txt")
			return
		}
		if r.Method == "DELETE" {
			if label == "delete-error" || label == "wipe-error" {
				http.Error(w, "cannot delete", 500)
				return
			}
			w.WriteHeader(204)
			return
		}
		if label == "open-error" {
			http.Error(w, "disappeared", 500)
			return
		}
		if label == "chunked" {
			w.(http.Flusher).Flush()
		}
		if label == "short-download" {
			w.Header().Set("Content-Length", "6")
		}
		io.WriteString(w, "hello")
	})
	if err != nil {
		return err
	}
	defer stop()
	args := []string{"get", "--verbose", p.dir}
	switch label {
	case "wipe-error":
		args[2] = "/dev/null"
	case "wait-refetch":
		args = append(args[:2], "--wait", p.dir)
	case "overwrite-dir":
		if err := os.Mkdir(filepath.Join(p.dir, label+".txt"), 0700); err != nil {
			return err
		}
		args = append(args[:2], "--conflict=overwrite", p.dir)
	}
	return p.record(label, p.command(p.run.ctx, false, args...), "")
}

// The loop prints each batch error, waits five seconds, and starts another
// batch. Cancel it when that retry reaches the inbox, leaving no timing race
// around the first batch's output.
func (p taildropCLIProbe) receiveLoop() error {
	ctx, cancel := context.WithCancel(p.run.ctx)
	defer cancel()
	var first atomic.Int64
	stop, err := p.serve(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now().UnixNano()
		if first.CompareAndSwap(0, now) {
			http.Error(w, "temporarily unavailable", 500)
			return
		}
		p.run.record(fmt.Sprintf("node%d.file.loop-backoff", p.node.index), time.Duration(now-first.Load()) >= 5*time.Second)
		cancel()
		<-r.Context().Done()
	})
	if err != nil {
		return err
	}
	defer stop()
	return p.record("loop", p.command(ctx, false, "get", "--loop", "--verbose", p.dir), "")
}
