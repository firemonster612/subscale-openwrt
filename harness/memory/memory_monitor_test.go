// Exercise peak sampling against a real process that releases a transient allocation.

package memory

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"subscale/harness/sys"
)

func TestMemoryMonitorChild(t *testing.T) {
	if os.Getenv("SUBSCALE_MEMORY_CHILD") != "1" {
		return
	}
	command := make([]byte, 1)
	next := func() {
		if _, err := io.ReadFull(os.Stdin, command); err != nil {
			t.Fatal(err)
		}
	}
	fmt.Println("ready")
	next()
	memory, err := unix.Mmap(-1, 0, 32<<20, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(memory); i += os.Getpagesize() {
		memory[i] = 1
	}
	fmt.Println("allocated")
	next()
	if os.Getenv("SUBSCALE_MEMORY_EXEC") == "1" {
		t.Fatal(unix.Exec("/bin/sleep", []string{"sleep", "30"}, os.Environ()))
	}
	if err := unix.Munmap(memory); err != nil {
		t.Fatal(err)
	}
	fmt.Println("released")
	next()
}

func startMemoryChild(t *testing.T, env ...string) (*exec.Cmd, io.WriteCloser, *bufio.Scanner) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestMemoryMonitorChild$")
	cmd.Env = append(os.Environ(), "SUBSCALE_MEMORY_CHILD=1")
	cmd.Env = append(cmd.Env, env...)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { input.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd, input, bufio.NewScanner(output)
}

func expectMemoryChild(t *testing.T, lines *bufio.Scanner, want string) {
	t.Helper()
	if !lines.Scan() || lines.Text() != want {
		t.Fatalf("child output %q, want %q", lines.Text(), want)
	}
}

func advanceMemoryChild(t *testing.T, input io.Writer) {
	t.Helper()
	if _, err := input.Write([]byte{'x'}); err != nil {
		t.Fatal(err)
	}
}

func TestMemoryMonitorRetainsPeak(t *testing.T) {
	cmd, input, lines := startMemoryChild(t)
	expectMemoryChild(t, lines, "ready")
	monitor := Watch(cmd.Process.Pid, os.Args[0])
	defer monitor.Finish()
	advanceMemoryChild(t, input)
	expectMemoryChild(t, lines, "allocated")
	// Release only after a sample that started after the allocation: the one
	// in progress now may have read the status before it.
	allocated := monitor.samples.Load() + 1
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sys.WaitFor(ctx, func() (bool, error) { return monitor.samples.Load() > allocated, nil }); err != nil {
		t.Fatal(err)
	}
	advanceMemoryChild(t, input)
	expectMemoryChild(t, lines, "released")
	usage, err := monitor.Finish()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	current, err := ParseStatus(string(data))
	if err != nil {
		t.Fatal(err)
	}
	if usage.RSSAnon < current.RSSAnon+16*1024 || usage.VMHWM < usage.RSSAnon || usage.PrivateRSS == 0 {
		t.Fatalf("peak %+v lost released allocation; current %+v", usage, current)
	}
}

func TestMemoryMonitorIgnoresLauncher(t *testing.T) {
	cmd, input, lines := startMemoryChild(t, "SUBSCALE_MEMORY_EXEC=1")
	expectMemoryChild(t, lines, "ready")
	advanceMemoryChild(t, input)
	expectMemoryChild(t, lines, "allocated")
	monitor := Watch(cmd.Process.Pid, "/bin/sleep")
	defer monitor.Finish()
	advanceMemoryChild(t, input)
	target, err := os.Stat("/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sys.WaitFor(ctx, func() (bool, error) {
		image, err := os.Stat(fmt.Sprintf("/proc/%d/exe", cmd.Process.Pid))
		return err == nil && os.SameFile(target, image), nil
	}); err != nil {
		t.Fatal(err)
	}
	usage, err := monitor.Finish()
	if err != nil || usage.Check() != nil || usage.RSSAnon == 0 || usage.PrivateRSS == 0 {
		t.Fatalf("launcher memory attributed to target executable: %+v: %v", usage, err)
	}
}

func TestMemfdCountsWrittenPagesOnce(t *testing.T) {
	before := memfdKB(os.Getpid())
	fd, err := unix.MemfdCreate("memory-test", unix.MFD_CLOEXEC)
	if err != nil {
		t.Skip("memfd_create:", err)
	}
	defer unix.Close(fd)
	dup, err := unix.Dup(fd)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dup)
	if _, err := unix.Pwrite(fd, make([]byte, 4<<20), 0); err != nil {
		t.Fatal(err)
	}
	if got := memfdKB(os.Getpid()) - before; got < 4096 || got >= 2*4096 {
		t.Fatalf("memfd counted %d kB, want 4096 once", got)
	}
}
