// Compare the loopback Taildrive child and enforce its process memory limits.

package scenario

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tailscale/xnet/webdav"

	"subscale/harness/memory"
	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "taildrive-child", nodes: 1, run: standaloneRun(taildriveChild)})
}

const driveFixedDate = "Sun, 06 Nov 1994 08:49:37 GMT"

type driveCase struct {
	name, method, path string
	header             http.Header
	body               string
	code               int
	chunked, wallClock bool
	sortProperties     bool
	sortResponses      bool // both servers list a directory in the file system's order
}

type driveClient struct {
	client      *http.Client
	token, addr string
}

func taildriveChild(ctx context.Context, impl pairing, out string, lines *strings.Builder) (err error) {
	binary, err := sys.ImplBinary(impl.daemon.String(), "tailscaled")
	if err != nil {
		return err
	}
	if err := driveArgs(ctx, binary, lines); err != nil {
		return err
	}
	root := filepath.Join(out, "share")
	if err := driveTree(root); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "serve-taildrive", "docs", root, "aux", filepath.Join(root, "tree"))
	cmd.Env = append(os.Environ(), "TZ=UTC")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	line, _, stop, err := startReady(cmd)
	if err != nil {
		return fail("Taildrive startup: %v (%s)", err, stderr.String())
	}
	defer stop()
	if impl.daemon == oursImpl {
		monitor := memory.Watch(cmd.Process.Pid, binary)
		defer func() {
			rss, sampleErr := monitor.Finish()
			err = errors.Join(err, sampleErr, checkMemory(rss, memory.Balanced),
				os.WriteFile(filepath.Join(out, "rss.txt"), []byte(rss.String()+"\n"), 0o644))
		}()
	}
	token, addr, ok := driveAddress(line)
	if !ok {
		return fail("invalid Taildrive startup line %q", line)
	}
	fmt.Fprintln(lines, "startup: <token>|127.0.0.1:<port>")
	transport := &http.Transport{DisableCompression: true, MaxIdleConnsPerHost: 4}
	defer transport.CloseIdleConnections()
	client := driveClient{client: &http.Client{Transport: transport, Timeout: 10 * time.Second},
		token: token, addr: addr}
	if err := client.idleConnections(ctx, lines); err != nil {
		return err
	}
	if err := client.properties(ctx, root, lines); err != nil {
		return err
	}
	if err := client.unicodeNames(ctx, root, lines); err != nil {
		return err
	}
	for _, req := range append(driveReadCases(), driveWriteCases()...) {
		response, err := client.request(ctx, req)
		if err != nil {
			return err
		}
		fmt.Fprintf(lines, "%s: %s\n", req.name, response)
	}
	if err := client.deepProperties(ctx, root, cmd.Process.Pid, lines); err != nil {
		return err
	}
	if err := client.deepWalk(ctx, root, lines); err != nil {
		return err
	}
	if err := client.taggedLock(ctx, lines); err != nil {
		return err
	}
	if err := client.locks(ctx, lines); err != nil {
		return err
	}
	return client.load(ctx, lines)
}

func driveArgs(ctx context.Context, binary string, lines *strings.Builder) error {
	for _, tc := range []struct{ arg, text string }{
		{"", "missing shares\n"}, {"docs", "need <sharename> <path> pairs\n"},
	} {
		cmd := exec.CommandContext(ctx, binary, "serve-taildrive")
		if tc.arg != "" {
			cmd.Args[0] = "tailscaled"
			cmd.Args = append(cmd.Args, tc.arg)
		}
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || string(out) != tc.text {
			return fail("Taildrive args %q: %q, %v", tc.arg, out, err)
		}
		fmt.Fprintf(lines, "args %q: exit 1, %q\n", tc.arg, out)
	}
	return nil
}

func driveAddress(line string) (token, addr string, ok bool) {
	token, addr, found := strings.Cut(strings.TrimSuffix(line, "\n"), "|")
	host, port, err := net.SplitHostPort(addr)
	number, portErr := strconv.ParseUint(port, 10, 16)
	key, keyErr := hex.DecodeString(token)
	ok = strings.HasSuffix(line, "\n") && found && err == nil && portErr == nil && number != 0 &&
		strconv.FormatUint(number, 10) == port && host == "127.0.0.1" && keyErr == nil &&
		len(key) == 32 && token == hex.EncodeToString(key)
	return
}

func driveTree(root string) error {
	tree := filepath.Join(root, "tree", "nested")
	if err := os.MkdirAll(tree, 0o755); err != nil {
		return err
	}
	text := filepath.Join(root, "hello.txt")
	if err := os.WriteFile(text, []byte("hello world\n"), 0o644); err != nil {
		return err
	}
	fixed, err := http.ParseTime(driveFixedDate)
	if err != nil {
		return err
	}
	fixed = fixed.Add(123 * time.Nanosecond)
	if err := os.Chtimes(text, fixed, fixed); err != nil {
		return err
	}
	for i := 0; i < 1000; i++ {
		if err := os.WriteFile(filepath.Join(tree, strconv.Itoa(i)), []byte("data"), 0o644); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(root, "large.bin"), bytes.Repeat([]byte{0xab}, 256<<10), 0o644)
}

func (c driveClient) expand(s string) string {
	return strings.NewReplacer("{token}", c.token, "{addr}", c.addr).Replace(s)
}

func (c driveClient) exchange(ctx context.Context, tc driveCase) (*http.Response, []byte, error) {
	var body io.Reader = strings.NewReader(tc.body)
	if tc.chunked {
		body = io.NopCloser(body)
	}
	path := c.expand(tc.path)
	url := "http://" + c.addr + path
	if path == "*" {
		url = "http://" + c.addr
	}
	req, err := http.NewRequestWithContext(ctx, tc.method, url, body)
	if err != nil {
		return nil, nil, err
	}
	if path == "*" {
		req.URL.Path = "*"
	}
	for name, values := range tc.header {
		for _, value := range values {
			req.Header.Add(name, c.expand(value))
		}
	}
	res, err := c.client.Do(req)
	if err != nil {
		return nil, nil, fail("%s: %v", tc.name, err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, nil, fail("%s: %v", tc.name, err)
	}
	want := fmt.Sprintf("%d %s", tc.code, webdav.StatusText(tc.code))
	if res.Proto != "HTTP/1.1" || res.Status != want {
		return nil, nil, fail("%s: got %s %s (%q), want HTTP/1.1 %s", tc.name, res.Proto, res.Status, data, want)
	}
	return res, data, nil
}

func (c driveClient) request(ctx context.Context, tc driveCase) (string, error) {
	res, data, err := c.exchange(ctx, tc)
	if err != nil {
		return "", err
	}
	if tc.sortProperties {
		data, err = sortDriveProperties(data)
		if err != nil {
			return "", fail("%s: %v", tc.name, err)
		}
	}
	if tc.sortResponses {
		data = sortDriveResponses(data)
	}
	return driveResponse(res, data, tc.wallClock)
}

func driveResponse(res *http.Response, data []byte, wallClock bool) (string, error) {
	h := res.Header
	h.Del("Connection")
	if res.Request.Method != "HEAD" {
		h.Del("Content-Length")
	}
	if h.Get("Date") != "" {
		h.Set("Date", "<date>")
	}
	if wallClock {
		for _, key := range []string{"Etag", "Last-Modified"} {
			if h.Get(key) != "" {
				h.Set(key, "<time-dependent>")
			}
		}
	}
	contentType := h.Get("Content-Type")
	if strings.HasPrefix(contentType, "multipart/byteranges") {
		_, params, err := mime.ParseMediaType(contentType)
		if err != nil || params["boundary"] == "" {
			return "", fail("bad multipart type %q: %v", contentType, err)
		}
		boundary := params["boundary"]
		h.Set("Content-Type", strings.ReplaceAll(contentType, boundary, "<boundary>"))
		data = bytes.ReplaceAll(data, []byte(boundary), []byte("<boundary>"))
	}
	headers, err := json.Marshal(h)
	return fmt.Sprintf("%s %s %s %q", res.Proto, res.Status, headers, data), err
}

func (c driveClient) load(ctx context.Context, lines *strings.Builder) error {
	const parallel = 4
	requests := parallel
	if tsanRun() {
		requests *= 16
	}
	for _, method := range []string{"GET", "PUT"} {
		var group sync.WaitGroup
		var failures [parallel]error
		for i := range parallel {
			group.Go(func() {
				for j := i; j < requests; j += parallel {
					req := driveCase{name: "parallel " + method, method: method,
						path: "/{token}/docs/large.bin", code: 200}
					if method == "PUT" {
						req.path = fmt.Sprintf("/{token}/docs/parallel-%d", j)
						req.body, req.code, req.wallClock = strings.Repeat("x", 256<<10), 201, true
					}
					if _, err := c.request(ctx, req); err != nil {
						failures[i] = err
						return
					}
				}
			})
		}
		group.Wait()
		if err := errors.Join(failures[:]...); err != nil {
			return err
		}
		fmt.Fprintf(lines, "parallel %s: %d requests\n", method, requests)
	}
	return nil
}

func (c driveClient) idleConnections(ctx context.Context, lines *strings.Builder) error {
	const keepAlive, unstarted = 3, 3
	var dial net.Dialer
	for i := range keepAlive + unstarted {
		conn, err := dial.DialContext(ctx, "tcp", c.addr)
		if err != nil {
			return err
		}
		defer conn.Close()
		if i >= keepAlive {
			continue
		}
		if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			return err
		}
		if _, err := io.WriteString(conn, "OPTIONS * HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
			return err
		}
		res, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "OPTIONS"})
		if err != nil {
			return err
		}
		if err := res.Body.Close(); err != nil {
			return err
		}
		if res.StatusCode != 200 || res.Close {
			return fail("idle keep-alive setup: %s, close=%t", res.Status, res.Close)
		}
	}
	active, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err := c.request(active, driveCase{name: "GET behind six idle connections", method: "GET",
		path: driveHello, code: 200}); err != nil {
		return err
	}
	fmt.Fprintln(lines, "GET served with six idle connections")
	return nil
}

func (c driveClient) taggedLock(ctx context.Context, lines *strings.Builder) error {
	var dial net.Dialer
	conn, err := dial.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	path := driveDocs + "/pending"
	if _, err := fmt.Fprintf(conn, "PUT %s HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\nExpect: 100-continue\r\n\r\n", c.expand(path)); err != nil {
		return err
	}
	in := bufio.NewReader(conn)
	put := &http.Request{Method: "PUT"}
	res, err := http.ReadResponse(in, put)
	if err != nil {
		return err
	}
	if err := res.Body.Close(); err != nil {
		return err
	}
	if res.StatusCode != 100 {
		return fail("pending PUT: got %s, want 100 Continue", res.Status)
	}
	response, err := c.request(ctx, driveCase{name: "tagged If with trailing slash", method: "DELETE", path: path,
		header: driveHeader("If", "</pending/> (<unknown-token>)"), code: 412})
	if err != nil {
		return err
	}
	if _, err := io.WriteString(conn, "x"); err != nil {
		return err
	}
	res, err = http.ReadResponse(in, put)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 201 {
		return fail("completed PUT: got %s, want 201 Created", res.Status)
	}
	fmt.Fprintf(lines, "tagged If with trailing slash: %s\n", response)
	return nil
}

func (c driveClient) deepWalk(ctx context.Context, root string, lines *strings.Builder) error {
	const src, dst = "deep-source", "deep-copy"
	for _, depth := range []int{998, 999} {
		branch := "x" + strings.Repeat("/x", depth-1)
		source := filepath.Join(root, src, branch)
		if err := os.MkdirAll(source, 0755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(source, "leaf"), []byte("copied"), 0644); err != nil {
			return err
		}
		code := 201
		if depth == 999 {
			code = 500
		}
		copy := driveCase{name: fmt.Sprintf("COPY with %d nested directories", depth), method: "COPY",
			path: driveDocs + "/" + src, header: driveHeader("Destination", "/"+dst), code: code}
		if _, err := c.request(ctx, copy); err != nil {
			return err
		}
		data, err := os.ReadFile(filepath.Join(root, dst, branch, "leaf"))
		if code == 201 && (err != nil || string(data) != "copied") {
			return fail("deep COPY leaf: got %q, %v", data, err)
		}
		if code == 500 && !errors.Is(err, os.ErrNotExist) {
			return fail("COPY beyond depth limit created the leaf: %q, %v", data, err)
		}
		for _, tree := range []string{dst, src} {
			if _, err := c.request(ctx, driveCase{name: "DELETE deep " + tree, method: "DELETE",
				path: driveDocs + "/" + tree, code: 204}); err != nil {
				return err
			}
			if _, err := os.Stat(filepath.Join(root, tree)); !errors.Is(err, os.ErrNotExist) {
				return fail("deep DELETE left %s: %v", tree, err)
			}
		}
		fmt.Fprintf(lines, "COPY at %d nested directories: %d, DELETE: 204\n", depth, code)
	}
	return nil
}
