// The cprobe process: one JSON request per line in, one JSON reply per line out.

package oracle

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
)

type probe struct {
	cmd     *exec.Cmd
	in      io.WriteCloser
	encoder *json.Encoder
	scanner *bufio.Scanner
}

// startProbe runs the probe at path; its stderr goes to ours.
func startProbe(ctx context.Context, path string) (*probe, error) {
	cmd := exec.CommandContext(ctx, path)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	scanner := bufio.NewScanner(out)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	return &probe{cmd: cmd, in: in, encoder: json.NewEncoder(in), scanner: scanner}, nil
}

// ask sends one request and returns the probe's reply.
func (p *probe) ask(input fieldValues) (fieldValues, error) {
	if err := p.encoder.Encode(input); err != nil {
		return nil, err
	}
	if !p.scanner.Scan() {
		return nil, fmt.Errorf("cprobe stopped answering: %v", p.scanner.Err())
	}
	var got fieldValues
	if err := json.Unmarshal(p.scanner.Bytes(), &got); err != nil {
		return nil, fmt.Errorf("cprobe response %q: %w", p.scanner.Text(), err)
	}
	return got, nil
}

// finish closes the probe's input and waits for it. A probe that exits non-zero, even
// after answering every request correctly (a sanitizer report at exit, say), fails the run.
func (p *probe) finish() error {
	p.in.Close()
	if err := p.cmd.Wait(); err != nil {
		return fmt.Errorf("cprobe %s: %w", p.cmd.Path, err)
	}
	return nil
}
