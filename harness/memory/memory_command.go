// Observe executable entry and exit so even immediate startup failures are sampled.

package memory

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

// StartCommand starts cmd, follows launcher execs to executable, and samples
// before its first instruction and just before exit as well as during its life.
// The returned wait function replaces cmd.Wait and must be called exactly once.
func StartCommand(cmd *exec.Cmd, executable string) (*Monitor, func() error, error) {
	type result struct {
		memory *Monitor
		err    error
	}
	started := make(chan result, 1)
	finished := make(chan error, 1)
	go func() {
		// ptrace operations and Start must belong to the same OS thread.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if cmd.SysProcAttr == nil {
			cmd.SysProcAttr = &syscall.SysProcAttr{}
		}
		cmd.SysProcAttr.Ptrace = true
		if err := cmd.Start(); err != nil {
			started <- result{err: err}
			return
		}
		memory, err := traceMemoryEntry(cmd.Process.Pid, executable)
		if err != nil {
			_ = syscall.PtraceDetach(cmd.Process.Pid)
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			started <- result{err: err}
			return
		}
		started <- result{memory: memory}
		err = traceMemoryExit(cmd.Process.Pid, memory)
		if err != nil {
			_ = syscall.PtraceDetach(cmd.Process.Pid)
			_ = cmd.Process.Kill()
		}
		finished <- err
	}()
	r := <-started
	if r.err != nil {
		return nil, nil, r.err
	}
	wait := func() error {
		err := <-finished
		return errors.Join(err, cmd.Wait())
	}
	return r.memory, wait, nil
}

func traceMemoryStop(pid int) (syscall.WaitStatus, error) {
	var status syscall.WaitStatus
	_, err := syscall.Wait4(pid, &status, syscall.WUNTRACED, nil)
	if err != nil {
		return status, err
	}
	if !status.Stopped() {
		return status, fmt.Errorf("memory trace pid %d exited before expected stop: %v", pid, status)
	}
	return status, nil
}

func traceMemoryEntry(pid int, executable string) (*Monitor, error) {
	image, err := os.Stat(executable)
	if err != nil {
		return nil, err
	}
	if _, err := traceMemoryStop(pid); err != nil {
		return nil, err
	}
	if err := syscall.PtraceSetOptions(pid, syscall.PTRACE_O_TRACEEXEC|syscall.PTRACE_O_TRACEEXIT); err != nil {
		return nil, err
	}
	for {
		current, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
		if err == nil && os.SameFile(image, current) {
			return Watch(pid, executable), nil
		}
		if err := syscall.PtraceCont(pid, 0); err != nil {
			return nil, err
		}
		status, err := traceMemoryStop(pid)
		if err != nil {
			return nil, err
		}
		if status.TrapCause() == syscall.PTRACE_EVENT_EXIT {
			return nil, fmt.Errorf("launcher pid %d exited before exec of %s", pid, executable)
		}
	}
}

func traceMemoryExit(pid int, memory *Monitor) error {
	signal := 0
	for {
		if err := syscall.PtraceCont(pid, signal); err != nil {
			return err
		}
		status, err := traceMemoryStop(pid)
		if err != nil {
			return err
		}
		if status.TrapCause() == syscall.PTRACE_EVENT_EXIT {
			// /proc still holds the target image at the exit event, even if it
			// ran for less than a scheduler tick. Detach lets cmd.Wait reap it.
			_, _ = memory.Finish()
			return syscall.PtraceDetach(pid)
		}
		signal = int(status.StopSignal())
		if status.TrapCause() > 0 {
			signal = 0
		}
	}
}
