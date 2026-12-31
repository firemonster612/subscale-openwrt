// Probes of our firewall runner in namespaces with a private view of system files and
// tools: shimmed iptables, a missing executable, read-only sysctls, a stuck command.

package check

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"tailscale.com/types/preftype"

	"subscale/harness/firewall"
	"subscale/harness/sys"
)

func checkIptablesWarnings(ctx context.Context) error {
	return inScratchNetns(ctx, "ipt", func(ns string) error {
		shim := `[ "$3 $4" != '-S ts-forward' ] || echo 'test warning' >&2`
		if out, err := runIptablesProbe(ctx, ns, shim, "iptables-warnings", nil); err != nil {
			return fmt.Errorf("stateful iptables setup: %w: %s", err, out)
		}
		out, err := sys.InNetns(ctx, ns, "iptables", "-S", "ts-forward").Output()
		if err != nil {
			return err
		}
		rules := string(out)
		drop := strings.Index(rules, "-A ts-forward -o tailscale0 -m conntrack ! --ctstate RELATED,ESTABLISHED -j DROP")
		accept := strings.Index(rules, "-A ts-forward -o tailscale0 -j ACCEPT")
		if drop < 0 || accept < 0 || drop > accept {
			return fmt.Errorf("expected stateful DROP before ACCEPT: %s", rules)
		}
		fmt.Println("PASS iptables warnings preserve stateful rule order")
		return nil
	})
}

func checkReferencedChains(ctx context.Context) error {
	for _, kind := range []string{"iptables", "nftables"} {
		if err := checkReferencedChain(ctx, kind); err != nil {
			return err
		}
	}
	return nil
}

func checkReferencedChain(ctx context.Context, kind string) error {
	return inScratchNetns(ctx, kind, func(ns string) error {
		if err := loadNftRules(ctx, ns, "table ip filter { chain ts-input {}; chain admin { jump ts-input; }; }"); err != nil {
			return fmt.Errorf("%s: %w", kind, err)
		}
		cmd := sys.InNetns(ctx, ns, sys.NativeBinary(netfilterCheck), "modes-"+kind)
		cmd.Stdin = modesInput(modesSet(preftype.NetfilterNoDivert), modesSet(preftype.NetfilterOff))
		cmd.Env = append(os.Environ(), "TS_DEBUG_FIREWALL_MODE="+kind)
		if out, err := cmd.CombinedOutput(); err != nil || string(out) != "ok\nerror\n" {
			return fmt.Errorf("%s referenced-chain setup and teardown: %v: %s", kind, err, out)
		}
		rules, err := firewall.Snapshot(ctx, ns, firewall.NativeNFTables)
		if err != nil {
			return err
		}
		if strings.Count(rules, "chain ts-input {") != 1 ||
			!strings.Contains(rules, "chain ts-input {\n\t}") ||
			!strings.Contains(rules, "jump ts-input") ||
			strings.Contains(rules, "chain ts-forward") || strings.Contains(rules, "chain ts-postrouting") {
			return fmt.Errorf("%s expected only the empty referenced chain to remain: %s", kind, rules)
		}
		fmt.Printf("PASS %s referenced chain does not block teardown\n", kind)
		return nil
	})
}

func runIptablesProbe(ctx context.Context, ns, script, name string, input io.Reader) ([]byte, error) {
	dir, err := os.MkdirTemp("", "iptables-probe-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	iptables, err := exec.LookPath("iptables")
	if err != nil {
		return nil, err
	}
	shim := "#!/bin/sh\n" + script + "\nexec " + iptables + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "iptables"), []byte(shim), 0700); err != nil {
		return nil, err
	}
	cmd := sys.InNetns(ctx, ns, sys.NativeBinary(netfilterCheck), name)
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "TS_DEBUG_FIREWALL_MODE=iptables")
	cmd.Stdin = input
	return cmd.CombinedOutput()
}

func checkPartialConnmark(ctx context.Context) error {
	return inScratchNetns(ctx, "mark", func(ns string) error {
		shim := `[ "$3 $4" != '-I OUTPUT' ] || exit 2`
		input := modesInput(modesSet(preftype.NetfilterOn), modesSet(preftype.NetfilterOff))
		if out, err := runIptablesProbe(ctx, ns, shim, "modes-iptables", input); err != nil || !strings.HasSuffix(string(out), "error\nok\n") {
			return fmt.Errorf("partial connmark setup and teardown: %v: %s", err, out)
		}
		for _, tool := range []string{"iptables", "ip6tables"} {
			out, err := sys.InNetns(ctx, ns, tool, "-t", "mangle", "-S").Output()
			if err != nil {
				return err
			}
			if strings.Contains(string(out), " -j CONNMARK ") {
				return fmt.Errorf("%s retained connmark after close: %s", tool, out)
			}
		}
		fmt.Println("PASS iptables removes partially installed connmark rules")
		return nil
	})
}

func checkPortRetry(ctx context.Context) error {
	return inScratchNetns(ctx, "port", func(ns string) error {
		shim := `if [ "$3 $4 $8" = '-A ts-input 10001' ] && [ ! -e "$0.failed" ]; then
			: > "$0.failed"
			exit 2
		fi`
		// The first port, then a mode that installs it; the change to the second fails once and is retried.
		input := modesInput(modesPort10000, modesSet(preftype.NetfilterNoDivert), modesPort10001, modesPort10001)
		if out, err := runIptablesProbe(ctx, ns, shim, "modes-iptables", input); err != nil || !strings.Contains(string(out), "updating UDP ports:") {
			return fmt.Errorf("expected a failed port change: %v: %s", err, out)
		}
		out, err := sys.InNetns(ctx, ns, "iptables", "-S", "ts-input").Output()
		if err != nil {
			return err
		}
		if strings.Contains(string(out), "--dport 10000") || !strings.Contains(string(out), "--dport 10001 -j ACCEPT") {
			return fmt.Errorf("expected only the new port to be allowed after retry: %s", out)
		}
		fmt.Println("PASS iptables retries the new UDP port after insertion fails")
		return nil
	})
}

func checkIPv6NATFallback(ctx context.Context) error {
	for _, listed := range []bool{true, false} {
		if err := checkIPv6NATProbe(ctx, listed); err != nil {
			return err
		}
	}
	return nil
}

func checkIPv6NATProbe(ctx context.Context, listed bool) error {
	dir, err := os.MkdirTemp("", "ip6tables-nat-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	ip6tables, err := exec.LookPath("ip6tables")
	if err != nil {
		return err
	}
	for name, script := range map[string]string{
		"ip6tables": "[ \"$2 $3\" != 'nat -S' ] || exit 2\nexec " + ip6tables + " \"$@\"\n",
		"modprobe":  "[ \"$1\" = ip6table_nat ] && : > \"$0.called\"\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0700); err != nil {
			return err
		}
	}
	proc := filepath.Join(dir, "proc")
	if err := os.MkdirAll(filepath.Join(proc, "net"), 0700); err != nil {
		return err
	}
	names := "filter\n"
	if listed {
		names += "nat\n"
	}
	if err := os.WriteFile(filepath.Join(proc, "net", "ip6_tables_names"), []byte(names), 0600); err != nil {
		return err
	}
	return inScratchNetns(ctx, "nat6", func(ns string) error {
		cmd := sys.InNetns(ctx, ns, "sh", "-eu", "-c", `mount --bind "$1" /proc; shift; exec "$@"`,
			"nat6-probe", proc, sys.NativeBinary(netfilterCheck), "modes-iptables")
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "TS_DEBUG_FIREWALL_MODE=iptables")
		cmd.Stdin = modesInput(modesSet(preftype.NetfilterNoDivert))
		if out, err := cmd.CombinedOutput(); err != nil || !strings.HasSuffix(string(out), "ok\n") {
			return fmt.Errorf("IPv6 NAT setup: %v: %s", err, out)
		}
		if out, err := sys.InNetns(ctx, ns, ip6tables, "-t", "nat", "-S", "ts-postrouting").CombinedOutput(); err != nil {
			return fmt.Errorf("missing IPv6 NAT chain with proc listed=%v: %w: %s", listed, err, out)
		}
		_, err = os.Stat(filepath.Join(dir, "modprobe.called"))
		if (listed && !os.IsNotExist(err)) || (!listed && err != nil) {
			return fmt.Errorf("unexpected modprobe result with proc listed=%v: %v", listed, err)
		}
		fmt.Printf("PASS IPv6 NAT fallback with proc listed=%v\n", listed)
		return nil
	})
}

func checkSrcValidMark(ctx context.Context) error {
	return inScratchNetns(ctx, "sysctl", func(ns string) error {
		const path = "/proc/sys/net/ipv4/conf/all/src_valid_mark"
		for _, test := range []struct{ mount, failure string }{
			{"mount --bind /proc/sys /proc/sys; mount -o remount,bind,ro /proc/sys", "open " + path + ": read-only file system"},
			{"mount --bind /dev/full " + path, "write " + path + ": no space left on device"},
		} {
			cmd := sys.InNetns(ctx, ns, "sh", "-eu", "-c", test.mount+`; exec "$@"`,
				"sysctl-probe", sys.NativeBinary(netfilterCheck), "modes-iptables")
			cmd.Env = append(os.Environ(), "TS_DEBUG_FIREWALL_MODE=iptables")
			cmd.Stdin = modesInput(modesSet(preftype.NetfilterOn), modesSet(preftype.NetfilterOff))
			out, err := cmd.CombinedOutput()
			want := "warning: failed to enable src_valid_mark: sysctl(net.ipv4.conf.all.src_valid_mark=1): " + test.failure
			if err != nil || !strings.HasSuffix(string(out), "ok\nok\n") || !strings.Contains(string(out), want) {
				return fmt.Errorf("expected %q: %v: %s", want, err, out)
			}
		}
		fmt.Println("PASS reverse-path sysctl open and write failures warn")
		return nil
	})
}

func checkForcedIptablesStartup(ctx context.Context) error {
	dir, err := os.MkdirTemp("", "iptables-missing-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for i, binary := range []string{sys.RefBinary("tailscaled"), sys.NativeBinary("subscaled")} {
		if err := checkMissingIptables(ctx, fmt.Sprintf("start%d", i), dir, binary); err != nil {
			return err
		}
	}
	fmt.Println("PASS forced iptables requires the executable before startup")
	return nil
}

func checkMissingIptables(ctx context.Context, purpose, dir, binary string) error {
	const want = `router.Up: setting netfilter mode: could not create new netfilter: exec: "iptables": executable file not found in $PATH`
	return inScratchNetns(ctx, purpose, func(ns string) error {
		wait, cancel := context.WithTimeout(ctx, 5*time.Second)
		cmd := sys.InNetns(wait, ns, binary, "--state=mem:", "--socket="+filepath.Join(dir, "sock"),
			"--statedir="+dir, "--no-logs-no-support")
		cmd.Env = append(os.Environ(), "PATH="+dir, "TS_DEBUG_FIREWALL_MODE=iptables")
		out, err := cmd.CombinedOutput()
		cancel()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), want) {
			return fmt.Errorf("%s: expected startup exit 1 with %q: %v: %s", binary, want, err, out)
		}
		return nil
	})
}

func checkFirewallCommandTimeout(ctx context.Context) error {
	return inScratchNetns(ctx, "timeout", func(ns string) error {
		// Closing both pipes still leaves a stuck child to wait for.
		shim := `if [ "$1" = --version ]; then
			exec 1>&- 2>&-
			exec /bin/sleep 60
		fi`
		start := time.Now()
		wait, cancel := context.WithTimeout(ctx, 40*time.Second)
		defer cancel()
		out, err := runIptablesProbe(wait, ns, shim, "command-timeout", nil)
		elapsed := time.Since(start)
		if err != nil || elapsed < 29*time.Second ||
			strings.Count(string(out), "netfilter: iptables timed out after 30 seconds\n") != 1 {
			return fmt.Errorf("expected ETIMEDOUT and one warning after 30s, got %v after %s: %s", err, elapsed, out)
		}
		fmt.Println("PASS firewall command times out even after closing its output")
		return nil
	})
}
