// Drive the C control client (test/control/controlcheck.c) and read its status events.

package check

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"

	"subscale/harness/sys"
)

// Commands test/control/controlcheck.c reads on stdin, one byte each.
const (
	controlUpdateHostinfo = "h" // switch to the Hostinfo with ShieldsUp set
	controlPause          = "p"
	controlResume         = "r"
	controlLogout         = "l"
	controlQuit           = "q"
)

// Status events that end the commands above.
func controlPolling(e controlEvent) bool   { return e.Poll }
func controlPaused(e controlEvent) bool    { return e.LoggedIn && !e.Poll }
func controlLoggedOut(e controlEvent) bool { return !e.LoggedIn && e.Error == "" }

type controlEvent struct {
	PeerKeys   []string `json:"peer_keys"`
	Authorized bool     `json:"authorized"`
	LoggedIn   bool     `json:"logged_in"`
	Poll       bool     `json:"poll"`
	Peers      int      `json:"peers"`
	Time       uint64   `json:"time"`
	Addresses  []string `json:"addresses"`
	AuthURL    string   `json:"auth_url"`
	Error      string   `json:"error"`
}

// controlProbeConfig is the C client's command line and trusted roots.
type controlProbeConfig struct {
	url      string
	hostinfo string // path of the Hostinfo JSON to register
	authkey  string
	mode     string // "default", "ephemeral" or "interactive"
	roots    string // SSL_CERT_FILE for an HTTPS server, when set
}

type controlProbe struct{ *probe }

func startControlProbe(ctx context.Context, cfg controlProbeConfig) (*controlProbe, error) {
	cmd := exec.CommandContext(ctx, sys.NativeBinary("controlcheck"), cfg.url, cfg.hostinfo, cfg.authkey, cfg.mode)
	if cfg.roots != "" {
		cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+cfg.roots)
	}
	p, err := startProbe(ctx, probeSpec{name: "controlcheck", cmd: cmd, quit: controlQuit, memory: memoryReported})
	if err != nil {
		return nil, err
	}
	return &controlProbe{p}, nil
}

// command sends commands and waits for the first event done accepts.
func (p *controlProbe) command(ctx context.Context, commands string, done func(controlEvent) bool) (controlEvent, error) {
	if err := p.send(commands); err != nil {
		return controlEvent{}, err
	}
	return p.wait(ctx, done)
}

// wait returns the first status event predicate accepts, skipping other output.
func (p *controlProbe) wait(ctx context.Context, predicate func(controlEvent) bool) (controlEvent, error) {
	for {
		line, err := p.line(ctx)
		if err != nil {
			return controlEvent{}, fmt.Errorf("waiting for controlcheck status: %w", err)
		}
		var e controlEvent
		if json.Unmarshal([]byte(line), &e) == nil && predicate(e) {
			return e, nil
		}
	}
}
