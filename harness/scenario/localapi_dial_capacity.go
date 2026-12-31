// Exercise caller-owned dials and UID isolation while relay slots are occupied.

package scenario

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"subscale/harness/command"
	"subscale/harness/sys"
)

func rawDial(path, host, port, network string) (*http.Response, net.Conn, error) {
	c, err := newLocalAPIClient(path).raw(context.Background(), net.Dialer{})
	if err != nil {
		return nil, nil, err
	}
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		c.Close()
		return nil, nil, fmt.Errorf("set dial deadline: %w", err)
	}
	const request = "POST /localapi/v0/dial HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: upgrade\r\nUpgrade: ts-dial\r\nDial-Host: %s\r\nDial-Port: %s\r\nDial-Network: %s\r\nContent-Length: 0\r\n\r\n"
	if _, err := fmt.Fprintf(c, request, host, port, network); err != nil {
		c.Close()
		return nil, nil, fmt.Errorf("write dial request: %w", err)
	}
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	return res, c, nil
}

func init() {
	command.RegisterInternal("dial-hold", func(_ context.Context, args []string) error {
		for i := 0; i < 4; i++ {
			res, c, err := rawDial(args[1], args[2], "22", "tcp")
			if err != nil {
				return err
			}
			defer c.Close()
			if res.StatusCode != 101 && (os.Getuid() == 0 || res.StatusCode != 503) {
				return fmt.Errorf("held dial: %d", res.StatusCode)
			}
		}
		fmt.Println("ready")
		_, err := io.Copy(io.Discard, os.Stdin)
		return err
	})
}

func dialCapacity(ctx context.Context, n *node, peer string) error {
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	path := n.socket()
	for _, uid := range []string{"0", "65534"} {
		cmd := sys.InNetns(ctx, n.netns(), "setpriv", "--reuid="+uid, "--regid="+uid, "--clear-groups", self, "dial-hold", path, peer)
		input, err := cmd.StdinPipe()
		if err != nil {
			return err
		}
		output, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			return err
		}
		line, err := bufio.NewReader(output).ReadString('\n')
		if err != nil || line != "ready\n" {
			input.Close()
			cmd.Wait()
			return fmt.Errorf("held dials uid %s: %q %v", uid, line, err)
		}
		host := "127.0.0.1"
		want := 200
		if uid != "0" {
			host, want = peer, 101
		}
		res, c, err := rawDial(path, host, "22", "tcp")
		if c != nil {
			c.Close()
		}
		input.Close()
		waitErr := cmd.Wait()
		if err != nil {
			return err
		}
		if res.StatusCode != want || (want == 200 && res.Header.Get("Dial-Self") != "true") {
			return fail("dial with uid %s holding relays: %d, want %d", uid, res.StatusCode, want)
		}
		if waitErr != nil {
			return waitErr
		}
	}
	return nil
}
