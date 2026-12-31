// Verify nc process semantics through the public LocalAPI protocol.

package scenario

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"subscale/harness/sys"
)

func ncOutputAPI(t *testing.T, dir string, ready <-chan struct{}) string {
	t.Helper()
	path := filepath.Join(dir, "api.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == localAPIStatusPath {
			_, _ = fmt.Fprint(w, `{"BackendState":"Running"}`)
			return
		}
		conn, out, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		<-ready
		_, err = out.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: ts-dial\r\n\r\n" + string(bytes.Repeat(
			[]byte("x"),
			8192,
		)))
		if err == nil {
			_ = out.Flush()
		}
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return path
}

func TestNCStdoutErrors(t *testing.T) {
	for _, pairing := range []string{"ref/pipe", "ours/pipe", "ref/full", "ours/full"} {
		t.Run(pairing, func(t *testing.T) {
			impl, sink, _ := strings.Cut(pairing, "/")
			dir, err := os.MkdirTemp("", "ncpipe-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			binary, err := sys.ImplBinary(impl, "tailscale")
			if err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(dir, "tailscale")
			if err := os.Symlink(binary, link); err != nil {
				t.Fatal(err)
			}
			ready := make(chan struct{})
			path := ncOutputAPI(t, dir, ready)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, link, "--socket="+path, "nc", "100.64.0.1", "22")
			input, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer input.Close()
			var output io.ReadCloser
			if sink == "pipe" {
				output, err = cmd.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
			} else {
				file, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer file.Close()
				cmd.Stdout = file
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			if output != nil {
				output.Close()
			}
			close(ready)
			err = cmd.Wait()
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatalf("wanted output error, got %v: %s", err, &stderr)
			}
			if sink == "full" {
				if exit.ExitCode() != 1 || stderr.String() != "write /dev/stdout: no space left on device\n" {
					t.Fatalf("wanted ENOSPC, got %v: %s", err, &stderr)
				}
				return
			}
			status := exit.Sys().(syscall.WaitStatus)
			if !status.Signaled() || status.Signal() != syscall.SIGPIPE {
				t.Fatalf("wanted SIGPIPE, got %v: %s", err, &stderr)
			}
		})
	}
}
