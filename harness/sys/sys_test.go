package sys

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func TestImplBinaryNamesTheMissingBuild(t *testing.T) {
	t.Setenv("OURS_BIN", t.TempDir()+"/subscaled")
	if _, err := ImplBinary("ours", "tailscaled"); err == nil || !strings.Contains(err.Error(), "tools/dev make") {
		t.Fatalf("ImplBinary with no built daemon = %v, want an error saying how to build it", err)
	}
}

func TestExitedLeavesStatusForWait(t *testing.T) {
	cmd := exec.Command("sh", "-c", "read line; exit 3")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if Exited(cmd.Process.Pid) {
		t.Fatal("running child reported as exited")
	}
	input.Close()
	if err := WaitFor(context.Background(), func() (bool, error) { return Exited(cmd.Process.Pid), nil }); err != nil {
		t.Fatal(err)
	}
	var exit *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exit) || exit.ExitCode() != 3 {
		t.Fatalf("Wait after Exited: %v", err)
	}
}

func TestDaemonSpecFlagsFollowTheContract(t *testing.T) {
	for _, c := range []struct {
		spec DaemonSpec
		want []string
	}{
		{DaemonSpec{Dir: "/n", TUN: "ts0"},
			[]string{"--state=/n/state", "--statedir=/n", "--socket=/n/tailscaled.sock", "--tun=ts0", "--port=0"}},
		{DaemonSpec{Dir: "/n", State: "mem:", Port: 41641},
			[]string{"--state=mem:", "--statedir=/n", "--socket=/n/tailscaled.sock", "--port=41641"}},
	} {
		if got := c.spec.Flags(); !slices.Equal(got, c.want) {
			t.Errorf("%+v.Flags() = %q, want %q", c.spec, got, c.want)
		}
	}
}
