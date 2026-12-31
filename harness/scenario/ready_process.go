// Start namespace helpers whose first line reports that they are ready.

package scenario

import (
	"bufio"
	"os/exec"
)

// startReady reads one complete line, retaining any buffered output for callers
// that continue reading. The command's context bounds startup and process life.
func startReady(cmd *exec.Cmd) (string, *bufio.Reader, func(), error) {
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return "", nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return "", nil, nil, err
	}
	stop := func() { stopProcess(cmd) }
	reader := bufio.NewReader(pipe)
	line, err := reader.ReadString('\n')
	if err != nil {
		stop()
		return line, nil, nil, err
	}
	return line, reader, stop, nil
}

func stopProcess(cmd *exec.Cmd) {
	if cmd.ProcessState == nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
}
