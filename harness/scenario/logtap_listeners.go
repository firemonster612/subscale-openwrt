// The listeners the logtap scenario opens on a daemon's live logs: `tailscale debug
// daemon-logs`, a raw LocalAPI logtap stream and one that stops reading, and the CLI
// runner that answers bugreport's recording prompt.

package scenario

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"subscale/harness/sys"
)

// logLines collects one listener's lines as they arrive.
type logLines struct {
	mu    sync.Mutex
	lines []string
	done  chan struct{}
}

func (l *logLines) read(r io.Reader) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		l.mu.Lock()
		l.lines = append(l.lines, scanner.Text())
		l.mu.Unlock()
	}
	close(l.done)
}

func (l *logLines) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.lines...)
}

// waitFor waits until some line contains text, or the listener ends, or 15 s pass.
func (l *logLines) waitFor(ctx context.Context, text string) bool {
	wait, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	found := false
	_ = sys.WaitFor(wait, func() (bool, error) {
		for _, line := range l.snapshot() {
			found = found || strings.Contains(line, text)
		}
		select {
		case <-l.done:
			return true, nil
		default:
		}
		return found, nil
	})
	return found
}

// cliListener runs `tailscale debug daemon-logs` with args until stop.
func cliListener(ctx context.Context, n *node, args ...string) (*logLines, func() string, error) {
	ctx, cancel := context.WithCancel(ctx)
	cmd := n.cliCommand(ctx, 0, append([]string{"debug", "daemon-logs"}, args...)...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		cancel()
		return nil, nil, err
	}
	l := &logLines{done: make(chan struct{})}
	go l.read(stdout)
	stop := sync.OnceValue(func() string {
		cancel()
		<-l.done
		_ = cmd.Wait()
		return strings.TrimSpace(stderr.String())
	})
	return l, stop, nil
}

// rawListener GETs logtap and keeps each streamed line; it reports the status and type.
func rawListener(ctx context.Context, n *node) (*logLines, string, func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	client := n.localAPIClient()
	response, err := client.stream(ctx, "GET", "/localapi/v0/logtap", nil, nil, 0)
	if err != nil {
		cancel()
		return nil, "", nil, err
	}
	head := fmt.Sprintf("%s %s", response.Status, response.Header.Get("Content-Type"))
	l := &logLines{done: make(chan struct{})}
	go l.read(response.Body)
	stop := sync.OnceFunc(func() {
		cancel()
		response.Body.Close()
		<-l.done
		client.transport.CloseIdleConnections()
	})
	return l, head, stop, nil
}

// cliInput answers the recording prompt before collecting the rest of the output.
func cliInput(ctx context.Context, n *node, input string, args ...string) (string, string, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cmd := n.cliCommand(ctx, 0, args...)
	var stdout, stderr strings.Builder
	cmd.Stderr = &stderr
	output, err := cmd.StdoutPipe()
	if err != nil {
		return "", "", 0, err
	}
	stdin, err := cmd.StdinPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		return "", "", 0, err
	}
	reader := bufio.NewReader(output)
	if slices.Contains(args, "--record") {
		for {
			line, err := reader.ReadString('\n')
			stdout.WriteString(line)
			if strings.Contains(line, "Recording started;") || err != nil {
				break
			}
		}
	}
	_, _ = io.WriteString(stdin, input)
	stdin.Close()
	_, readErr := io.Copy(&stdout, reader)
	code, err := processExitCode(cmd.Wait())
	return stdout.String(), stderr.String(), code, errors.Join(readErr, err)
}

// stalledListener connects to logtap, reads its first line and then never reads again.
func stalledListener(n *node) (net.Conn, string, error) {
	c, err := n.localAPIClient().raw(context.Background(), net.Dialer{})
	if err != nil {
		return nil, "", err
	}
	if _, err := io.WriteString(c, "GET /localapi/v0/logtap HTTP/1.1\r\nHost: local-tailscaled.sock\r\n\r\n"); err != nil {
		c.Close()
		return nil, "", err
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var got []byte
	buf := make([]byte, 256)
	for !strings.Contains(string(got), "[logtap connected]") {
		k, err := c.Read(buf)
		if err != nil {
			c.Close()
			return nil, string(got), err
		}
		got = append(got, buf[:k]...)
	}
	status, _, _ := strings.Cut(string(got), "\r\n")
	return c, status, nil
}
