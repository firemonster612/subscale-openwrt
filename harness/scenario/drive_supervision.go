// Compare the per-user file server lifecycle and DriveShares bus messages.

package scenario

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"tailscale.com/ipn"

	"subscale/harness/memory"
	"subscale/harness/sys"
)

const (
	driveOwner    = "nobody"
	driveOwnerUID = 65534
)

func driveTestOwner(_ *scenarioRun, n *node) error {
	passwd, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return err
	}
	entries := strings.Split(string(passwd), "\n")
	for i, entry := range entries {
		if strings.HasPrefix(entry, driveOwner+":") {
			entries[i] = entry[:strings.LastIndexByte(entry, ':')] + ":/bin/sh"
			path := filepath.Join(n.dir, "drive-passwd")
			if err := os.WriteFile(path, []byte(strings.Join(entries, "\n")), 0o644); err != nil {
				return err
			}
			n.launcher = []string{"unshare", "--mount", "sh", "-ec",
				`mount --bind "$1" /etc/passwd; shift; exec "$@"`, "sh", path}
			return nil
		}
	}
	return fmt.Errorf("missing %s from the test image's passwd file", driveOwner)
}

func driveSupervision(r scenarioRun) (err error) {
	n := r.nodes[0]
	dir := filepath.Join(n.dir, "owner's share")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chown(dir, driveOwnerUID, 65534); err != nil {
		return err
	}
	add := func() error {
		out, err := n.cliCommand(r.ctx, driveOwnerUID, "drive", "share", "docs", dir).CombinedOutput()
		if err != nil {
			return fail("drive share as %s: %v (%s)", driveOwner, err, out)
		}
		return nil
	}
	if err := driveObserveShares(r, 0, "drive share notification", add, "docs", dir); err != nil {
		return err
	}
	child, err := waitDriveChild(r.ctx, n, "docs", dir)
	if err != nil {
		return err
	}
	if err := killDriveChild(child.pid); err != nil {
		return err
	}
	if err := waitDriveReaped(r.ctx, child.pid, false); err != nil {
		return err
	}
	restarted, err := waitDriveChild(r.ctx, n, "docs", dir)
	if err != nil {
		return err
	}
	defer func() {
		if restarted.pid != 0 {
			err = errors.Join(err, killDriveChild(restarted.pid))
		}
	}()
	r.record("drive child restarted", driveOwner)
	if err := drivePeerProxy(r, dir); err != nil {
		return err
	}
	if n.impl.daemon == oursImpl {
		measured, err := waitDriveChild(r.ctx, n, "docs", dir)
		if err != nil {
			return err
		}
		if err := errors.Join(checkMemory(measured.usage, memory.Balanced),
			os.WriteFile(filepath.Join(r.out, "drive-child-rss.txt"), []byte(measured.usage.String()+"\n"), 0o644)); err != nil {
			return err
		}
	}
	if err := driveObserveShares(r, ipn.NotifyInitialDriveShares, "drive initial shares",
		func() error { return nil }, "docs", dir); err != nil {
		return err
	}
	if err := driveObserveShares(r, 0, "drive last share removed",
		func() error { return driveCLI(r, 0, "unshare", "docs") }, "", ""); err != nil {
		return err
	}
	if n.impl.daemon == oursImpl {
		wrapped := restarted.parent != n.cmd.Process.Pid
		if wrapped {
			if err := waitDriveReaped(r.ctx, restarted.parent, false); err != nil {
				return err
			}
		}
		if err := waitDriveReaped(r.ctx, restarted.pid, wrapped); err != nil {
			return err
		}
		restarted.pid = 0
	}
	return nil
}

func driveObserveShares(r scenarioRun, mask ipn.NotifyWatchOpt, label string, trigger func() error, name, dir string) error {
	seen := false
	err := recordLiveNotify(r, r.nodes[0], mask, label, trigger, func(n ipn.Notify) any {
		shares := n.DriveShares
		if shares.IsNil() {
			return nil
		}
		seen = (shares.Len() == 0 && name == "") ||
			(shares.Len() == 1 && shares.At(0).Name() == name && shares.At(0).Path() == dir && shares.At(0).As() == driveOwner)
		if seen {
			return shares.Len()
		}
		return nil
	})
	if err == nil && !seen {
		return fail("%s: expected DriveShares for %q", label, name)
	}
	return err
}

type driveChild struct {
	pid, parent int
	usage       memory.Usage
}

func waitDriveChild(parent context.Context, n *node, name, dir string) (driveChild, error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	var child driveChild
	err := sys.WaitFor(ctx, func() (bool, error) {
		procs, err := os.ReadDir("/proc")
		if err != nil {
			return false, err
		}
		wantArgs := "\x00serve-taildrive\x00" + name + "\x00" + dir + "\x00"
		for _, proc := range procs {
			p, err := strconv.Atoi(proc.Name())
			if err != nil {
				continue
			}
			base := filepath.Join("/proc", proc.Name())
			args, _ := os.ReadFile(filepath.Join(base, "cmdline"))
			exe, _, _ := strings.Cut(string(args), "\x00")
			if (filepath.Base(exe) != "tailscaled" && filepath.Base(exe) != "subscaled") ||
				!strings.HasSuffix(string(args), wantArgs) {
				continue
			}
			status, err := os.ReadFile(filepath.Join(base, "status"))
			if err != nil {
				continue
			}
			uid := fmt.Sprintf("Uid:\t%d\t%d\t%d\t%d\n", driveOwnerUID, driveOwnerUID, driveOwnerUID, driveOwnerUID)
			if !strings.Contains(string(status), uid) {
				return false, fail("drive file server did not switch to %s", driveOwner)
			}
			if !driveListenerReady(ctx, n, base) {
				continue
			}
			_, parentLine, _ := strings.Cut(string(status), "\nPPid:")
			parentField, _, _ := strings.Cut(parentLine, "\n")
			ppid, err := strconv.Atoi(strings.TrimSpace(parentField))
			if err != nil || ppid <= 1 {
				return false, fail("drive file server PID %d has invalid parent %q", p, parentField)
			}
			usage, err := memory.ParseStatus(string(status))
			child = driveChild{pid: p, parent: ppid, usage: usage}
			return err == nil, err
		}
		return false, nil
	})
	if err != nil {
		return driveChild{}, fail("waiting for %s file server: %v", driveOwner, err)
	}
	return child, nil
}

// Read the owner's loopback listeners in this node's namespace and require a
// Taildrive HTTP response. The LocalAPI address route only accepts PUT.
func driveListenerReady(ctx context.Context, n *node, proc string) bool {
	tcp, err := os.ReadFile(filepath.Join(proc, "net", "tcp"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(tcp), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 || fields[3] != "0A" || fields[7] != strconv.Itoa(driveOwnerUID) {
			continue
		}
		hexPort, loopback := strings.CutPrefix(fields[1], "0100007F:")
		if !loopback {
			continue
		}
		port, err := strconv.ParseUint(hexPort, 16, 16)
		if err != nil {
			continue
		}
		url := fmt.Sprintf("http://127.0.0.1:%d/readiness", port)
		out, err := sys.InNetns(ctx, n.netns(),
			"curl", "--silent", "--noproxy", "*", "--max-time", "1",
			"--output", "/dev/null", "--write-out", "%{http_code}", url).Output()
		if err == nil && string(out) == "403" {
			return true
		}
	}
	return false
}

func waitDriveReaped(parent context.Context, pid int, orphan bool) error {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	proc := fmt.Sprintf("/proc/%d", pid)
	if err := sys.WaitFor(ctx, func() (bool, error) {
		// In an isolated scenario the worker is PID 1. It reaps servers orphaned
		// by a killed su process, as the system's init would outside the scenario.
		if orphan && os.Getpid() == 1 {
			_, err := syscall.Wait4(pid, nil, syscall.WNOHANG, nil)
			if err != nil && !errors.Is(err, syscall.ECHILD) && !errors.Is(err, syscall.EINTR) {
				return false, err
			}
		}
		_, err := os.Stat(proc)
		if errors.Is(err, os.ErrNotExist) {
			return true, nil
		}
		return false, err
	}); err != nil {
		return fail("file server PID %d was not reaped: %v", pid, err)
	}
	return nil
}

func killDriveChild(pid int) error {
	child, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	defer child.Release()
	if err := child.Kill(); !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	return nil
}
