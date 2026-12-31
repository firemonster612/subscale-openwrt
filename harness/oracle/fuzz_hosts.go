package oracle

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"subscale/harness/command"
)

// hosts_file compares, exactly and in order, the addresses Go's pure resolver
// finds for a name in /etc/hosts, up to the C resolver's four per family. A line
// containing a NUL is malformed: C drops it, and the reference never sees it.
func init() {
	command.Register("oracle-hosts", hostsReferenceWorker)
	registerOp(oracleOp{
		name: "hosts_file", requestKeys: []fieldName{fieldHex, fieldDomain},
		examples: []fields{
			hostsInput("192.0.2.3 other node.example # comment", "NODE.EXAMPLE."),
			hostsInput("020.0.0.1 node.example\n::1\tnode.example\r\n192.0.2.1 node.example", "node.example"),
			hostsInput("192.0.2.3 localhost\n192.0.2.3 localhost\n", "localhost"),
			hostsInput("192.0.2.3 localhost.\n", "localhost"),
			hostsInput("192.0.2.3 node.example\x00 corrupt\n2001:db8::1 node.example\n", "node.example"),
		},
		generate: randomHosts, reference: referenceHosts,
	})
}

func hostsInput(text, name string) fields {
	f := encoded([]byte(text))
	f.set(fieldDomain, encoded([]byte(name)).get(fieldHex))
	return f
}

func randomHosts(r *rand.Rand) fields {
	var text strings.Builder
	name := fmt.Sprintf("node-%x.example", r.Int31())
	for range r.Intn(12) {
		ip := fmt.Sprintf("192.0.2.%d", r.Intn(8))
		if oneIn(r, 2) {
			ip = fmt.Sprintf("2001:DB8::%x", r.Intn(8))
		}
		if oneIn(r, 8) {
			ip = "bad-ip" // Both parsers ignore malformed addresses.
		}
		names := "other.example"
		if oneIn(r, 2) {
			names += "\t" + name
		}
		if oneIn(r, 2) {
			names = strings.ToUpper(names) + "."
		}
		fmt.Fprintf(&text, "\t%s  %s # trailing comment\r\n", ip, names)
	}
	if oneIn(r, 2) {
		name = strings.ToUpper(name) + "."
	}
	return hostsInput(text.String(), name)
}

func referenceHosts(f fields) fields {
	file, err := os.CreateTemp("", "oracle-hosts-*")
	if err != nil {
		panic(err)
	}
	defer os.Remove(file.Name())
	// A line containing a NUL is malformed. The C line reader discards it.
	for line := range strings.SplitAfterSeq(string(unhex(f.get(fieldHex))), "\n") {
		if !strings.ContainsRune(line, 0) {
			if _, err := file.WriteString(line); err != nil {
				file.Close()
				panic(err)
			}
		}
	}
	if err := file.Close(); err != nil {
		panic(err)
	}
	cmd := exec.Command("/proc/self/exe", "oracle-hosts", file.Name(), string(unhex(f.get(fieldDomain))))
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
	cmd.Env = append(os.Environ(), "GOMAXPROCS=2")
	output, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			panic(fmt.Errorf("hosts reference worker: %w: %s", err, exit.Stderr))
		}
		panic(err)
	}
	return encoded(output)
}

// Go's pure resolver reads /etc/hosts directly and caches it for five seconds.
// Each worker has its own mount namespace, lookup, and cache.
func hostsReferenceWorker(ctx context.Context, args []string) error {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return err
	}
	if err := unix.Mount(args[1], "/etc/hosts", "", unix.MS_BIND, ""); err != nil {
		return err
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, &net.DNSError{IsNotFound: true}
		},
	}
	addrs, err := resolver.LookupHost(ctx, args[2])
	if err != nil {
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) {
			return err
		}
	}
	// Match the C resolver's per-family ordered sets and fixed limits.
	var byFamily [2][]string
	for _, s := range addrs {
		ip := netip.MustParseAddr(s)
		i := int(b2u(ip.Is6()))
		if len(byFamily[i]) < 4 && !slices.Contains(byFamily[i], s) {
			byFamily[i] = append(byFamily[i], s)
		}
	}
	for _, family := range byFamily {
		for _, addr := range family {
			fmt.Println(addr)
		}
	}
	return nil
}
