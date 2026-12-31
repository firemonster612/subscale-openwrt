// nftables transactions run by the pinned firewall and by ours from the same rules:
// both must print the same results and leave the same rules.

package check

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/mdlayher/netlink"
	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/unix"
	"tailscale.com/health"
	"tailscale.com/types/logger"
	"tailscale.com/types/preftype"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/linuxfw"
	"tailscale.com/wgengine/router"
	_ "tailscale.com/wgengine/router/osrouter"

	"subscale/harness/firewall"
	"subscale/harness/sys"
)

const (
	// nftOwnerCommand holds the mangle table owned until its stdin closes.
	nftOwnerCommand = netfilterCheck + "-owner"
	// nftReferenceCommand runs the pinned firewall's side of the nftCase it names.
	nftReferenceCommand = netfilterCheck + "-reference"
)

// nftCase is one transaction. Our side is test/os/netfiltertransactioncheck.c run
// with the case's name.
type nftCase struct {
	name string
	// rules is the nft script loaded before the transaction.
	rules string
	// ownedMangle runs the transaction while another netlink socket owns the mangle
	// table, so a late step of connmark setup fails.
	ownedMangle bool
	// session drives a program that keeps running and returns what it observed; nil
	// runs the program once and observes its output and the rules it leaves.
	session func(ctx context.Context, ns string, argv []string) (string, error)
	// reference is the pinned firewall's side.
	reference func(context.Context) error
}

const cleanupRules = "table ip filter { chain INPUT { type filter hook input priority filter; }; chain ts-input { ip saddr 192.0.2.0/24 drop; }; chain admin { jump ts-input; }; }"

var nftCases = []nftCase{
	{name: "modes", session: runModeScript, reference: referenceNetfilterModes},
	{name: "connmark", ownedMangle: true, reference: referenceOperation(nil, linuxfw.NetfilterRunner.AddConnmarkSaveRule)},
	{name: "cleanup", reference: referenceCleanup,
		rules: cleanupRules},
	{name: "stateful-add", reference: referenceOperation(statefulSetup(), addStatefulRule)},
	{name: "stateful-del", reference: referenceOperation(statefulSetup(addStatefulRule), delStatefulRule)},
}

// compareNftTransaction runs c with the reference, then with ours, each in a fresh
// namespace, and compares what each observed.
func compareNftTransaction(ctx context.Context, c nftCase) error {
	self, err := sys.HarnessBinary()
	if err != nil {
		return err
	}
	sides := [2][]string{{self, nftReferenceCommand, c.name}, {sys.NativeBinary(netfilterCheck), c.name}}
	var results [2]string
	for i, argv := range sides {
		err := inScratchNetns(ctx, strconv.Itoa(i), func(ns string) error {
			var err error
			results[i], err = c.observe(ctx, ns, argv)
			return err
		})
		if err != nil {
			return err
		}
	}
	if results[0] != results[1] {
		return fmt.Errorf("%s: reference:\n%s\nours:\n%s", c.name, results[0], results[1])
	}
	fmt.Printf("PASS nftables transaction %s\n", c.name)
	return nil
}

func (c nftCase) observe(ctx context.Context, ns string, argv []string) (string, error) {
	if err := loadNftRules(ctx, ns, c.rules); err != nil {
		return "", err
	}
	if c.session != nil {
		return c.session(ctx, ns, argv)
	}
	if c.ownedMangle {
		release, err := holdMangleOwner(ctx, ns)
		if err != nil {
			return "", err
		}
		defer release()
	}
	out, err := sys.InNetns(ctx, ns, argv...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s: %w: %s", c.name, err, out)
	}
	snapshot, err := firewall.Snapshot(ctx, ns, firewall.NativeNFTables)
	return string(out) + snapshot, err
}

// holdMangleOwner starts nftOwnerCommand in ns and waits until it owns the mangle table.
func holdMangleOwner(ctx context.Context, ns string) (func(), error) {
	self, err := sys.HarnessBinary()
	if err != nil {
		return nil, err
	}
	owner := sys.InNetns(ctx, ns, self, nftOwnerCommand)
	input, err := owner.StdinPipe()
	if err != nil {
		return nil, err
	}
	output, err := owner.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := owner.Start(); err != nil {
		return nil, err
	}
	release := func() { input.Close(); owner.Wait() }
	scanner := bufio.NewScanner(output)
	if !scanner.Scan() || scanner.Text() != "ready" {
		release()
		return nil, fmt.Errorf("owner fixture not ready: %v", scanner.Err())
	}
	return release, nil
}

// nftTableOwner is NFT_TABLE_F_OWNER from linux/netfilter/nf_tables.h, which
// golang.org/x/sys/unix does not define.
const nftTableOwner = 2

// ownNftMangle creates an IPv6 mangle table owned by its netlink socket, which then
// rejects mutations by any other socket, and holds it until stdin closes.
func ownNftMangle(context.Context, []string) error {
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	// The pinned nftables library does not marshal Table.Flags. Set OWNER
	// through the UAPI and keep its owning socket alive during the probe.
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_TABLE_NAME, Data: []byte("mangle\x00")},
		{Type: unix.NFTA_TABLE_FLAGS, Data: []byte{0, 0, 0, nftTableOwner}},
	})
	if err != nil {
		return err
	}
	// A batch's nfgenmsg names the subsystem in res_id, big-endian; a table's names its family.
	batch := []byte{unix.AF_UNSPEC, unix.NFNETLINK_V0, 0, unix.NFNL_SUBSYS_NFTABLES}
	table := []byte{unix.NFPROTO_IPV6, unix.NFNETLINK_V0, 0, 0}
	_, err = conn.SendMessages([]netlink.Message{
		{Header: netlink.Header{Type: unix.NFNL_MSG_BATCH_BEGIN, Flags: netlink.Request}, Data: batch},
		{Header: netlink.Header{Type: unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWTABLE,
			Flags: netlink.Request | netlink.Acknowledge | netlink.Create | netlink.Excl}, Data: append(table, attrs...)},
		{Header: netlink.Header{Type: unix.NFNL_MSG_BATCH_END, Flags: netlink.Request}, Data: batch},
	})
	if err != nil {
		return err
	}
	if _, err := conn.Receive(); err != nil {
		return err
	}
	fmt.Println("ready")
	_, err = io.Copy(io.Discard, os.Stdin)
	return err
}

func referenceNftTransaction(ctx context.Context, args []string) error {
	byName := modes{}
	for _, c := range nftCases {
		byName[c.name] = c.reference
	}
	return byName.run(ctx, "case", args)
}

// referenceCleanup runs the pinned cleanup. Its log lines are compared too, as ours
// writes them to stderr without timestamps.
func referenceCleanup(context.Context) error {
	linuxfw.NfTablesCleanUp(func(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) })
	return nil
}

// referenceOperation runs setup, if any, on a pinned nftables runner, then op, and
// prints whether op failed.
func referenceOperation(setup func(context.Context, linuxfw.NetfilterRunner) error, op func(linuxfw.NetfilterRunner) error) func(context.Context) error {
	return func(ctx context.Context) error {
		r, err := linuxfw.New(logger.Discard, "nftables")
		if err != nil {
			return err
		}
		if setup != nil {
			if err := setup(ctx, r); err != nil {
				return err
			}
		}
		if op(r) != nil {
			fmt.Println("error")
		} else {
			fmt.Println("ok")
		}
		return nil
	}
}

// statefulSetup installs the chains and base rules for tailscale0, runs steps, then
// removes the IPv6 filter table under the runner.
func statefulSetup(steps ...func(linuxfw.NetfilterRunner) error) func(context.Context, linuxfw.NetfilterRunner) error {
	return func(ctx context.Context, r linuxfw.NetfilterRunner) error {
		base := []func(linuxfw.NetfilterRunner) error{linuxfw.NetfilterRunner.AddChains, addBase}
		for _, step := range append(base, steps...) {
			if err := step(r); err != nil {
				return err
			}
		}
		if out, err := exec.CommandContext(ctx, "nft", "delete", "table", "ip6", "filter").CombinedOutput(); err != nil {
			return fmt.Errorf("remove IPv6 filter: %s: %w", out, err)
		}
		return nil
	}
}

func addBase(r linuxfw.NetfilterRunner) error         { return r.AddBase("tailscale0") }
func addStatefulRule(r linuxfw.NetfilterRunner) error { return r.AddStatefulRule("tailscale0") }
func delStatefulRule(r linuxfw.NetfilterRunner) error { return r.DelStatefulRule("tailscale0") }

// referenceNetfilterModes keeps one pinned router alive and sets each netfilter mode
// read from stdin, while an administrator removes rules and chains under it.
func referenceNetfilterModes(context.Context) error {
	device, err := tun.CreateTUN("tailscale0", 1280)
	if err != nil {
		return err
	}
	defer device.Close()
	bus := eventbus.New()
	r, err := router.New(logger.Discard, device, nil, health.NewTracker(bus), bus)
	if err != nil {
		return err
	}
	if err := r.Up(); err != nil {
		return err
	}
	var mode [1]byte
	for {
		if _, err := os.Stdin.Read(mode[:]); err != nil {
			return nil
		}
		err := r.Set(&router.Config{NetfilterMode: parseModeByte(mode[0]), NetfilterKind: "nftables"})
		if err != nil {
			fmt.Println("error")
		} else {
			fmt.Println("ok")
		}
	}
}

// modeStep is one step of the modes case: the router changes netfilter mode, or an
// administrator changes the rules under it. Either way the rules are snapshotted after.
type modeStep interface {
	apply(ctx context.Context, s *modeSession) error
}

// setMode asks the router for a netfilter mode and records its answer.
type setMode preftype.NetfilterMode

// adminNft runs an administrator's nft commands.
type adminNft string

var modeScript = []modeStep{
	setMode(preftype.NetfilterOn),
	adminNft("flush chain ip filter INPUT"),
	setMode(preftype.NetfilterNoDivert),
	setMode(preftype.NetfilterOn),
	adminNft("flush chain ip filter INPUT; delete chain ip filter INPUT"),
	setMode(preftype.NetfilterNoDivert),
	setMode(preftype.NetfilterOn),
	adminNft("add chain ip filter INPUT { type filter hook input priority filter; }; flush chain ip6 filter INPUT; delete chain ip6 filter INPUT"),
	setMode(preftype.NetfilterNoDivert),
	setMode(preftype.NetfilterOn),
}

// A mode crosses the router's stdin as one ASCII digit, the value of preftype.NetfilterMode and
// of the C side's enum netfilter_mode (src/prefs/netfilter_mode.h).
func (m setMode) byte() byte                      { return '0' + byte(m) }
func parseModeByte(b byte) preftype.NetfilterMode { return preftype.NetfilterMode(b - '0') }

// modesCommand is one byte of a modes-* router's stdin (test/os/netfiltertransactioncheck.c):
// a mode, which the router answers "ok" or "error", or a listen port change, answered with nothing.
type modesCommand byte

const (
	modesPort10000 modesCommand = 'p'
	modesPort10001 modesCommand = 'q'
)

// modesSet asks the router for netfilter mode m.
func modesSet(m preftype.NetfilterMode) modesCommand { return modesCommand(setMode(m).byte()) }

// modesInput is a modes-* router's stdin carrying cmds.
func modesInput(cmds ...modesCommand) io.Reader {
	b := make([]byte, len(cmds))
	for i, c := range cmds {
		b[i] = byte(c)
	}
	return bytes.NewReader(b)
}

// modeSession is a router program running in ns, fed modes on stdin.
type modeSession struct {
	ns     string
	input  io.Writer
	output *bufio.Scanner
	result strings.Builder
}

func (m setMode) apply(_ context.Context, s *modeSession) error {
	if _, err := s.input.Write([]byte{m.byte()}); err != nil {
		return err
	}
	if !s.output.Scan() {
		return fmt.Errorf("router stopped: %v", s.output.Err())
	}
	s.result.WriteString(s.output.Text() + "\n")
	return nil
}

func (a adminNft) apply(ctx context.Context, s *modeSession) error {
	return loadNftRules(ctx, s.ns, string(a))
}

// runModeScript starts argv, a router program, in ns and runs modeScript against it.
func runModeScript(ctx context.Context, ns string, argv []string) (string, error) {
	cmd := sys.InNetns(ctx, ns, argv...)
	input, err := cmd.StdinPipe()
	if err != nil {
		return "", err
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	defer func() { input.Close(); cmd.Wait() }()
	s := &modeSession{ns: ns, input: input, output: bufio.NewScanner(output)}
	for _, step := range modeScript {
		if err := step.apply(ctx, s); err != nil {
			return "", err
		}
		snapshot, err := firewall.Snapshot(ctx, ns, firewall.NativeNFTables)
		if err != nil {
			return "", err
		}
		s.result.WriteString(snapshot)
	}
	return s.result.String(), nil
}
