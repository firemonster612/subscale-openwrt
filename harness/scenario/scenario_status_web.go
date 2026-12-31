// Compare the status listener against a fixed LocalAPI status document.

package scenario

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"subscale/harness/sys"

	"golang.org/x/sys/unix"
)

func init() {
	register(scenarioDef{name: "status-web", nodes: 2, run: bodyRun(statusWeb), line: statusWebLine})
}

func statusWebLine(key, raw string, normalize func(string) string) (string, bool) {
	if strings.HasSuffix(key, ".cli") {
		return normalize(raw), true
	}
	return raw, true
}

const statusWebFixture = `{"BackendState":"Running","MagicDNSSuffix":"tail.test","TailscaleIPs":["100.64.0.1","fd7a:115c:a1e0::1"],"Self":{"UserID":65},"User":{"1":{"LoginName":"u&ser@example.com"}},"Peer":{
"nodekey:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef":{"PublicKey":"nodekey:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","UserID":65,"HostName":"1 Box.local","DNSName":"zed.tail.test.","TailscaleIPs":["100.64.0.2"],"OS":"linux","RxBytes":123,"TxBytes":456,"Active":true,"CurAddr":"10.0.0.1:1234"},
"nodekey:1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef":{"PublicKey":"nodekey:1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","UserID":2,"HostName":"hide-this-host","DNSName":"abc.tail.test.","OS":"macOS","Active":true,"Relay":"<derp>","ExitNodeOption":true},
"nodekey:2123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef":{"PublicKey":"nodekey:2123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","DNSName":"hidden.tail.test.","ShareeNode":true}}}`

func statusWebOwners() string {
	users := make([]string, 0, 64)
	for id := 1; id < 65; id++ {
		users = append(users, strconv.Quote(strconv.Itoa(id))+`:{"LoginName":"owner@example.com"}`)
	}
	status := strings.Replace(statusWebFixture, `"1":{"LoginName":"u&ser@example.com"}`,
		strings.Join(users, ",")+`,"65":{"LoginName":"u&ser@example.com"}`, 1)
	// Four more rows move the page past Go's automatic Content-Length threshold.
	status = strings.TrimSuffix(status, "}}")
	for id := 3; id < 7; id++ {
		key := fmt.Sprintf("nodekey:%x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", id)
		status += fmt.Sprintf(`,%q:{"PublicKey":%q,"UserID":%d,"DNSName":"extra%d.tail.test.","OS":"linux"}`, key, key, id, id)
	}
	return status + "}}"
}

func statusWebNode(r scenarioRun, n *node) error {
	mock := *n
	mock.dir = filepath.Join(n.dir, "status-web")
	if err := os.Mkdir(mock.dir, 0o755); err != nil {
		return err
	}
	if err := os.Symlink(filepath.Join(n.dir, "tailscale"), filepath.Join(mock.dir, "tailscale")); err != nil {
		return err
	}
	listener, err := net.Listen("unix", mock.socket())
	if err != nil {
		return err
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/localapi/v0/status" {
			http.NotFound(w, req)
			return
		}
		if req.URL.RawQuery == "peers=false" {
			_, _ = io.WriteString(w, "{}")
			return
		}
		_, _ = io.WriteString(w, statusWebOwners())
	})}
	defer server.Close()
	go func() { _ = server.Serve(listener) }()
	if err := recordCLI(r, &mock, "status", "--web", "--listen=invalid"); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	defer cancel()
	cmd := mock.cliCommand(ctx, 0, "status", "--web", "--browser=false", "--active", "--peers=false", "--listen=127.0.0.1:0")
	url, stop, err := statusWebStart(cmd, cancel)
	if err != nil {
		return err
	}
	defer stop()
	r.record("status-web.url", strings.HasPrefix(url, "http://127.0.0.1:"))
	if err := sys.InNetnsThread(n.netns(), func() error {
		for _, req := range []struct{ method, path string }{{"GET", ""}, {"GET", "?q=1"}, {"HEAD", ""}, {"POST", ""}, {"GET", "favicon.ico"}} {
			if err := statusWebProbe(r, ctx, req.method, url, req.path); err != nil {
				return err
			}
		}
		return statusWebKeepAlive(r, ctx, url)
	}); err != nil {
		return err
	}
	if err := statusWebListen(r, &mock); err != nil {
		return err
	}
	return statusWebHosts(r, &mock)
}

func statusWebStart(cmd *exec.Cmd, cancel context.CancelFunc) (string, func(), error) {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return "", nil, err
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return "", nil, err
	}
	stop := func() { cancel(); _ = cmd.Wait() }
	line, err := bufio.NewReader(stdout).ReadString('\n')
	url, ok := strings.CutPrefix(line, "Serving Tailscale status at ")
	if err != nil || !ok || !strings.HasSuffix(url, " ...\n") {
		stop()
		return "", nil, fmt.Errorf("invalid listener message %q: %v", line, err)
	}
	return strings.TrimSuffix(url, " ...\n"), stop, nil
}

func statusWebListen(r scenarioRun, mock *node) error {
	if err := sys.IP(r.ctx, "-n", mock.netns(), "-6", "addr", "add", "fe80::1234/64", "dev", "lo", "nodad"); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.ctx, 2*time.Second)
	url, stop, err := statusWebStart(mock.cliCommand(ctx, 0, "status", "--web", "--browser=false",
		"--listen=[fe80::1234%lo]:0"), cancel)
	if err != nil {
		return err
	}
	stop()
	if !strings.HasPrefix(url, "http://[fe80::1234]:") {
		return fmt.Errorf("unexpected scoped listen URL: %q", url)
	}
	return statusWebIPv4Fallback(r, mock)
}

func statusWebIPv4Fallback(r scenarioRun, mock *node) error {
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0}, // seccomp_data.nr
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 3, K: unix.SYS_SOCKET},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 16}, // seccomp_data.args[0]
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: unix.AF_INET6},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EAFNOSUPPORT)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	raw := make([]byte, binary.Size(filter))
	if _, err := binary.Encode(raw, binary.NativeEndian, filter); err != nil {
		return err
	}
	path := filepath.Join(mock.dir, "ipv4-only.bpf")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		return err
	}
	for _, listen := range []string{":0", "0.0.0.0:0"} {
		ctx, cancel := context.WithTimeout(r.ctx, 2*time.Second)
		argv := append([]string{"setpriv", "--seccomp-filter", path, "--"},
			mock.cliArgv("status", "--web", "--browser=false", "--listen="+listen)...)
		_, stop, err := statusWebStart(sys.InNetns(ctx, mock.netns(), argv...), cancel)
		if err != nil {
			return fmt.Errorf("listen %s with IPv6 sockets disabled: %w", listen, err)
		}
		stop()
	}
	return nil
}

// The same DNS-only name works with "files dns" and fails with "files".
func statusWebHosts(r scenarioRun, mock *node) error {
	if err := sys.IP(r.ctx, "-n", mock.netns(), "addr", "add", "192.0.2.82/32", "dev", "lo"); err != nil {
		return err
	}
	nss := filepath.Join(mock.dir, "nsswitch.conf")
	resolv := filepath.Join(mock.dir, "resolv.conf")
	if err := os.WriteFile(resolv, []byte("nameserver "+bridgeIP+"\n"), 0600); err != nil {
		return err
	}
	const listen = "status-web.external.test"
	command := func(ctx context.Context) *exec.Cmd {
		argv := append([]string{"unshare", "--mount", "sh", "-eu", "-c", `
mount --bind "$1" /etc/nsswitch.conf
mount --bind "$2" /etc/resolv.conf
shift 2
exec "$@"
`, "status-web-hosts", nss, resolv},
			mock.cliArgv("status", "--web", "--browser=false", "--listen="+listen+":0")...)
		return sys.InNetns(ctx, mock.netns(), argv...)
	}
	if err := os.WriteFile(nss, []byte("hosts: files dns\n"), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.ctx, 2*time.Second)
	url, stop, err := statusWebStart(command(ctx), cancel)
	if err != nil {
		return err
	}
	stop()
	if !strings.HasPrefix(url, "http://192.0.2.82:") {
		return fmt.Errorf("unexpected DNS listen URL: %q", url)
	}
	if err := os.WriteFile(nss, []byte("hosts: files # no DNS\n"), 0600); err != nil {
		return err
	}
	ctx, cancel = context.WithTimeout(r.ctx, 2*time.Second)
	defer cancel()
	out, err := command(ctx).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "lookup "+listen+": no such host") {
		return fmt.Errorf("expected files-only lookup miss, got %q (%v)", out, err)
	}
	return nil
}

func statusWebProbe(r scenarioRun, ctx context.Context, method, url, path string) error {
	req, err := http.NewRequestWithContext(ctx, method, url+path, nil)
	if err != nil {
		return err
	}
	// Dial synchronously on the namespace thread, before net/http can spawn a goroutine.
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", req.URL.Host)
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	if err := req.Write(conn); err != nil {
		return err
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	r.record("status-web.http", map[string]any{"method": method, "path": path, "status": response.StatusCode,
		"type": response.Header.Get("Content-Type"), "length": response.ContentLength, "body": string(body)})
	return err
}

// Keep one accepted socket idle while another sends pipelined requests.
func statusWebKeepAlive(r scenarioRun, ctx context.Context, url string) error {
	host := strings.TrimSuffix(strings.TrimPrefix(url, "http://"), "/")
	idle, err := (&net.Dialer{}).DialContext(ctx, "tcp", host)
	if err != nil {
		return err
	}
	defer idle.Close()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", host)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	requests := "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 5\r\nCookie: " +
		strings.Repeat("x", 2048) + "\r\n\r\nhello" +
		"POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\nCookie: " +
		strings.Repeat("x", 512<<10) + "\r\n\r\n4\r\nbody\r\n0\r\n\r\n" +
		"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, requests); err != nil {
		return err
	}
	reader := bufio.NewReader(conn)
	for i := 0; i < 3; i++ {
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			return fmt.Errorf("pipelined response %d: %w", i, err)
		}
		_, err = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != 200 || response.Close != (i == 2) ||
			len(response.TransferEncoding) != 1 || response.TransferEncoding[0] != "chunked" {
			return fmt.Errorf("pipelined response %d: %s close=%v encoding=%v error=%v", i,
				response.Status, response.Close, response.TransferEncoding, err)
		}
	}
	r.record("status-web.keep-alive", true)
	return nil
}

func statusWeb(r scenarioRun) error {
	if _, err := r.t.dnsAuthorityAt(answerA(82), "53"); err != nil {
		return err
	}
	for _, n := range r.nodes {
		if err := statusLastWrite(r, n, r.nodes[1-n.index]); err != nil {
			return err
		}
		if err := statusWebNode(r, n); err != nil {
			return err
		}
	}
	return nil
}

func statusLastWrite(r scenarioRun, n, peer *node) error {
	ip, err := peer.ipv4(r.ctx)
	if err != nil {
		return err
	}
	_, stderr, code, err := n.cli(r.ctx, "ping", "--c=1", "--timeout=5s", "--until-direct=false", ip)
	if err != nil || code != 0 {
		return fmt.Errorf("ping for LastWrite: exit %d, %v, %s", code, err, stderr)
	}
	body, err := n.localAPI(r.ctx, "/localapi/v0/status")
	if err != nil {
		return err
	}
	var status struct {
		Peer map[string]struct{ LastWrite time.Time }
	}
	if err := json.Unmarshal([]byte(body), &status); err != nil {
		return err
	}
	for _, p := range status.Peer {
		if !p.LastWrite.IsZero() {
			return nil
		}
	}
	return fmt.Errorf("status lacks LastWrite after a discovery ping")
}
