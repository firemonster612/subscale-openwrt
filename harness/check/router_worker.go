// The router workers: their stdin protocol, the driver for either worker, and
// the pinned Linux router run as one.

package check

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/health"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus"
	"tailscale.com/wgengine/router"

	"subscale/harness/sys"
)

// Commands both router workers read, one per line: test/os/routercheck.c and
// routerReference. Each answers OK or ERR. The C worker also takes
// routerHealth, routerPacket and routerDial.
const (
	routerQuit   = "Q"
	routerClose  = "C" // Close the router
	routerSetNil = "N" // Set(nil)
	// routerSetCommand "S <locals> <routes> <local routes> <snat> <stateful> <prefixes...>" calls Set.
	routerSetCommand = "S"
	routerHealth     = "H" // the route reconcile health warning appears and then clears
	routerPacket     = "P" // a packet round trip through the TUN
	routerDial       = "D" // "D <addr> <1|0>": whether a dial to addr uses the TUN
)

// routerWorker is a router driven over stdin: the reference or test/os/routercheck.c.
type routerWorker struct{ *probe }

func startRouterWorker(ctx context.Context, ns, binary string, env []string, args ...string) (*routerWorker, error) {
	cmd := sys.InNetns(ctx, ns, append([]string{binary}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	p, err := startProbe(ctx, probeSpec{name: binary + " router", cmd: cmd, quit: routerQuit + "\n"})
	if err != nil {
		return nil, err
	}
	if err := p.expect(ctx, "READY"); err != nil {
		p.stop()
		return nil, fmt.Errorf("%s router failed to start: %w", binary, err)
	}
	return &routerWorker{p}, nil
}

// set sends command and returns the worker's OK or ERR.
func (w *routerWorker) set(ctx context.Context, command string) (string, error) {
	if err := w.send(command + "\n"); err != nil {
		return "", err
	}
	line, err := w.line(ctx)
	if err != nil || (line != "OK" && line != "ERR") {
		return "", fmt.Errorf("router command %q failed: %q %v", command, line, err)
	}
	return line, nil
}

// routerSet encodes cfg as a routerSetCommand line.
func routerSet(cfg router.Config) string {
	fields := []string{routerSetCommand}
	lists := [][]netip.Prefix{cfg.LocalAddrs, cfg.Routes, cfg.LocalRoutes}
	for _, list := range lists {
		fields = append(fields, strconv.Itoa(len(list)))
	}
	fields = append(fields, boolDigit(cfg.SNATSubnetRoutes), boolDigit(cfg.StatefulFiltering))
	for _, list := range lists {
		for _, p := range list {
			fields = append(fields, p.String())
		}
	}
	return strings.Join(fields, " ")
}

func boolDigit(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// parseRouterSet decodes the fields of a routerSetCommand line.
func parseRouterSet(fields []string) (*router.Config, error) {
	if len(fields) < 6 {
		return nil, fmt.Errorf("short router config")
	}
	var counts [5]int
	for i := range counts {
		n, err := strconv.Atoi(fields[i+1])
		if err != nil || n < 0 {
			return nil, fmt.Errorf("bad router count")
		}
		counts[i] = n
	}
	if len(fields) != 6+counts[0]+counts[1]+counts[2] {
		return nil, fmt.Errorf("bad router config length")
	}
	cfg := &router.Config{SNATSubnetRoutes: counts[3] != 0, StatefulFiltering: counts[4] != 0}
	pos := 6
	for i, list := range []*[]netip.Prefix{&cfg.LocalAddrs, &cfg.Routes, &cfg.LocalRoutes} {
		for range counts[i] {
			p, err := netip.ParsePrefix(fields[pos])
			if err != nil {
				return nil, err
			}
			*list = append(*list, p)
			pos++
		}
	}
	return cfg, nil
}

// routerReference runs the pinned Linux router as a worker. It keeps the TUN
// after Close so the check observes router teardown alone.
func routerReference() error {
	t, err := tun.CreateTUN("tailscale0", 1280)
	if err != nil {
		return err
	}
	defer t.Close()
	bus := eventbus.New()
	r, err := router.New(logger.Logf(func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }), t, nil, health.NewTracker(bus), bus)
	if err != nil {
		return err
	}
	if err := r.Up(); err != nil {
		return err
	}
	defer r.Close()
	fmt.Println("READY")
	s := bufio.NewScanner(os.Stdin)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) == 0 {
			return fmt.Errorf("empty router command")
		}
		switch fields[0] {
		case routerQuit:
			return nil
		case routerClose:
			err = r.Close()
		case routerSetNil:
			err = r.Set(nil)
		case routerSetCommand:
			cfg, parseErr := parseRouterSet(fields)
			if parseErr != nil {
				return parseErr
			}
			err = r.Set(cfg)
		default:
			return fmt.Errorf("unknown router command")
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			fmt.Println("ERR")
		} else {
			fmt.Println("OK")
		}
	}
	return s.Err()
}
