// Exercise CLI foreground session lifetime through Ctrl-C.

package scenario

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"time"

	"subscale/harness/sys"
)

func serveCLIForeground(ctx context.Context, s *serveClient) error {
	for _, args := range [][]string{{"serve", "--http=8081", "text:foreground"}, {"funnel", "--tcp=443", "22"}} {
		if _, _, _, err := s.request(ctx, "POST", "{}", ""); err != nil {
			return err
		}
		if err := serveForegroundOnce(ctx, s, args); err != nil {
			return err
		}
		s.record("serve.cli.disconnected", "foreground removed")
	}
	return nil
}

func serveForegroundOnce(ctx context.Context, s *serveClient, args []string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := s.node.cliCommand(ctx, 0, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	waited := false
	defer func() {
		if !waited {
			stopProcess(cmd)
		}
	}()
	reader := bufio.NewReader(stdout)
	var output strings.Builder
	for !strings.Contains(output.String(), "Press Ctrl+C to exit.\n") {
		line, err := reader.ReadString('\n')
		output.WriteString(line)
		if err != nil {
			_ = cmd.Wait()
			waited = true
			return fail("foreground output: %s %s %v", output.String(), stderr.String(), err)
		}
	}
	code, body, _, err := s.request(ctx, "GET", "", "")
	if err != nil || code != 200 {
		return fail("foreground config: %d %s %v", code, body, err)
	}
	var config map[string]json.RawMessage
	if err = json.Unmarshal([]byte(body), &config); err != nil {
		return err
	}
	var foreground map[string]json.RawMessage
	if err = json.Unmarshal(config["Foreground"], &foreground); err != nil || len(foreground) != 1 {
		return fail("missing foreground: %s", body)
	}
	for _, value := range foreground {
		config["Foreground"], _ = json.Marshal(map[string]json.RawMessage{"<session>": value})
	}
	s.record("serve.cli.foreground", map[string]any{"args": args, "config": config})
	if err = cmd.Process.Signal(os.Interrupt); err != nil {
		return err
	}
	rest, readErr := io.ReadAll(reader)
	output.Write(rest)
	err = cmd.Wait()
	waited = true
	s.record("serve.cli.interrupt", map[string]any{"stdout": output.String(), "stderr": stderr.String(), "success": err == nil})
	if err != nil || readErr != nil {
		return fail("foreground exit: %v %v", err, readErr)
	}
	return sys.WaitFor(ctx, func() (bool, error) {
		code, body, _, err := s.request(ctx, "GET", "", "")
		return code == 200 && body == "{}", err
	})
}
