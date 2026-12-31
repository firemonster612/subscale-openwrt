// Drive a C check program: send commands on its stdin and read its stdout lines.

package check

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"

	"subscale/harness/memory"
)

// probe is a running check program. Its stdout lines arrive in order; its
// stderr is kept and printed when it stops.
type probe struct {
	name    string
	input   io.WriteCloser
	lines   chan string
	stderr  bytes.Buffer
	quit    string
	memory  probeMemory
	sampler *memory.Monitor // set when memory is memorySampled
	wait    func() error
	stopped bool
}

// probeMemory is how a probe's memory is held to the daemon's ceilings. The zero
// value leaves it unchecked.
type probeMemory int

const (
	// memoryReported checks the status and smaps_rollup fields the program
	// prints on stderr as it exits (test/support/memory.h).
	memoryReported probeMemory = iota + 1
	// memorySampled samples the program's executable from outside for its whole life.
	memorySampled
)

// probeSpec says how to run a check program.
type probeSpec struct {
	name       string // labels errors and output
	cmd        *exec.Cmd
	quit       string // the command that makes the program exit
	memory     probeMemory
	executable string // for memorySampled: the program cmd runs, directly or through a launcher
}

// startProbe starts spec's program.
func startProbe(ctx context.Context, spec probeSpec) (*probe, error) {
	p := &probe{name: spec.name, lines: make(chan string, 512), quit: spec.quit, memory: spec.memory}
	var err error
	if p.input, err = spec.cmd.StdinPipe(); err != nil {
		return nil, err
	}
	stdout, err := spec.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	spec.cmd.Stderr = &p.stderr
	if spec.memory == memorySampled {
		p.sampler, p.wait, err = memory.StartCommand(spec.cmd, spec.executable)
	} else {
		p.wait, err = spec.cmd.Wait, spec.cmd.Start()
	}
	if err != nil {
		return nil, err
	}
	go p.read(ctx, stdout)
	return p, nil
}

func (p *probe) read(ctx context.Context, stdout io.Reader) {
	defer close(p.lines)
	for s := bufio.NewScanner(stdout); s.Scan(); {
		select {
		case p.lines <- s.Text():
		case <-ctx.Done():
			return
		}
	}
}

// send writes command to the program's stdin.
func (p *probe) send(command string) error {
	_, err := io.WriteString(p.input, command)
	return err
}

// line returns the program's next stdout line.
func (p *probe) line(ctx context.Context) (string, error) {
	select {
	case line, ok := <-p.lines:
		if !ok {
			return "", fmt.Errorf("%s exited", p.name)
		}
		return line, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// next returns the rest of the next line, which must start with prefix.
func (p *probe) next(ctx context.Context, prefix string) (string, error) {
	line, err := p.line(ctx)
	if err != nil {
		return "", fmt.Errorf("waiting for %q: %w", prefix, err)
	}
	rest, ok := strings.CutPrefix(line, prefix)
	if !ok {
		return "", fmt.Errorf("%s output %q, want %q", p.name, line, prefix)
	}
	return rest, nil
}

// expect fails unless the next line is want.
func (p *probe) expect(ctx context.Context, want string) error {
	rest, err := p.next(ctx, want)
	if err == nil && rest != "" {
		err = fmt.Errorf("%s output %q, want %q", p.name, want+rest, want)
	}
	return err
}

// stop checks sampled memory before asking the program to quit and reported
// memory after exit. Later calls return nil.
func (p *probe) stop() error {
	if p.stopped {
		return nil
	}
	p.stopped = true
	var memoryErr error
	if p.memory == memorySampled {
		memoryErr = p.checkUsage(p.sampler.Finish())
	}
	_ = p.send(p.quit)
	p.input.Close()
	err := p.wait()
	fmt.Print(p.stderr.String())
	if err != nil {
		err = fmt.Errorf("%s: %w", p.name, err)
	}
	if p.memory == memoryReported {
		memoryErr = p.checkUsage(memory.Parse(p.stderr.String()))
	}
	return errors.Join(err, memoryErr)
}

func (p *probe) checkUsage(usage memory.Usage, err error) error {
	if err != nil {
		return fmt.Errorf("%s memory: %w", p.name, err)
	}
	fmt.Println(p.name, usage)
	return usage.Check()
}
