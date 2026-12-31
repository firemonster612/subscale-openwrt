// Run one variant in a separate process with private networking and writable system paths.

package scenario

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"subscale/harness/sys"
)

const scenarioWorkerEnv = "UTS_SCENARIO_WORKER"

func runIsolated(ctx context.Context, def *scenarioDef, impls []pairing, out string) (string, error) {
	out, err := filepath.Abs(out)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(out, 0755); err != nil {
		return "", err
	}
	entries, err := os.ReadDir(out)
	if err != nil {
		return "", err
	}
	if len(entries) != 0 {
		return "", fmt.Errorf("scenario output directory must be empty: %s", out)
	}
	scratch, err := os.MkdirTemp("", "scenario-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(scratch)
	self, err := sys.HarnessBinary()
	if err != nil {
		return "", err
	}
	log, err := os.Create(filepath.Join(out, "worker.log"))
	if err != nil {
		return "", err
	}
	defer log.Close()
	cmd := isolatedCommand(ctx, def.privateUTS, nil, self, "run", "-scenario", def.name, "-impls", pairingList(impls), "-out", out)
	// A worker and its reference nodes need little CPU. Avoid giving every Go
	// runtime the whole machine's parallel GC/scheduler budget at once.
	cmd.Env = append(os.Environ(), scenarioWorkerEnv+"=1", "TMPDIR="+scratch, "GOMAXPROCS=2")
	cmd.Stdout, cmd.Stderr = log, log
	runErr := cmd.Run()
	transcript, readErr := os.ReadFile(filepath.Join(out, "transcript.txt"))
	if runErr != nil {
		if reason, err := os.ReadFile(filepath.Join(out, "failure.txt")); err == nil {
			return string(transcript), fail("%s", reason)
		}
		return string(transcript), fmt.Errorf("scenario worker: %w; see %s", runErr, log.Name())
	}
	return string(transcript), readErr
}

// isolatedCommand prepares the same private lab for scenarios and benchmarks.
// prefix, when set, wraps unshare and all its descendants.
func isolatedCommand(ctx context.Context, privateUTS bool, prefix []string, argv ...string) *exec.Cmd {
	namespaces := []string{"--mount", "--net", "--pid", "--fork", "--mount-proc", "--kill-child=SIGKILL", "--propagation", "private"}
	if privateUTS {
		namespaces = append(namespaces, "--uts")
	}
	args := append(prefix, "unshare")
	args = append(args, namespaces...)
	args = append(args, "sh", "-eu", "-c", `
mount --bind /proc/sys /proc/sys
mount -o remount,bind,ro /proc/sys
mount -t tmpfs -o mode=0755 tmpfs /run
mkdir -p /run/netns
chmod 1777 "$TMPDIR"
mount --bind "$TMPDIR" /tmp
cp -a /etc "$TMPDIR/etc"
mount --bind "$TMPDIR/etc" /etc
mkdir -m 0700 "$TMPDIR/home"
for file in .bashrc .profile .bash_logout; do
    if [ -f "/root/$file" ]; then cp "/root/$file" "$TMPDIR/home/"; fi
done
mount --bind "$TMPDIR/home" /root
ip link set lo up
exec "$@"
`, "lab-worker")
	args = append(args, argv...)
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = 15 * time.Second
	return cmd
}

func runWorker(ctx context.Context, def *scenarioDef, impls []pairing, out string) error {
	err := runScenario(ctx, def, impls, out)
	var failure *scenarioFailure
	if errors.As(err, &failure) {
		err = errors.Join(err, os.WriteFile(filepath.Join(out, "failure.txt"), []byte(err.Error()), 0600))
	}
	return err
}
