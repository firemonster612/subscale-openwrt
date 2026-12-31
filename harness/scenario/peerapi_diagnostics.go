// Compare the PeerAPI debug pages and Wake-on-LAN form requests.

package scenario

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"time"

	"subscale/harness/sys"
)

//go:embed scripts/peer_api_diagnostics.py
var peerAPIDiagnosticsProbe string

// Refresh after the tunnel has its addresses. The daemons subscribe to different
// startup events, and WoL reads the monitor's cached interfaces.
func refreshWoLInterfaces(parent context.Context, n *node) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	const changes = "netmon_link_change"
	before, err := scrapeCounters(ctx, n, changes)
	if err != nil {
		return err
	}
	if err := sys.IP(ctx, "-n", n.netns(), "addr", "add", "127.0.0.2/32", "dev", "lo"); err != nil {
		return err
	}
	return sys.WaitFor(ctx, func() (bool, error) {
		values, err := scrapeCounters(ctx, n, changes)
		return err == nil && values[0] > before[0], err
	})
}

func peerAPIDiagnostics(r scenarioRun, port uint16, label string) error {
	out, err := sys.InNetns(r.ctx, r.nodes[0].netns(), "python3", "-c", peerAPIDiagnosticsProbe,
		r.addresses[1], fmt.Sprint(port)).CombinedOutput()
	if err != nil {
		return fmt.Errorf("PeerAPI %s: %w: %s", label, err, out)
	}
	var replies []struct {
		Name, Body string
		Status     int
		Headers    map[string]string
	}
	if err := json.Unmarshal(out, &replies); err != nil {
		return fmt.Errorf("decode PeerAPI replies: %w", err)
	}
	for _, reply := range replies {
		body := any(reply.Body)
		if reply.Status == 200 {
			body, err = normalizePeerAPIDiagnostics(reply.Name, reply.Body)
			if err != nil {
				return fmt.Errorf("PeerAPI %s %s: %w", label, reply.Name, err)
			}
		}
		r.record(label+"."+reply.Name, map[string]any{"status": reply.Status, "headers": reply.Headers, "body": body})
	}
	return nil
}

var (
	diagnosticIfIndex      = regexp.MustCompile(`(<tr><td>|"\()[0-9]+(</td>|\))`)
	diagnosticLinkLocal    = regexp.MustCompile(`fe80:[a-f0-9:]+/64`)
	diagnosticMagicHeading = regexp.MustCompile(`<h2[^>]*><a[^>]*>#</a> [^<]+</h2>|<h3 id=[^>]+><a[^>]*>\[[^]]+\]</a> - [^<]*</h3>`)
	diagnosticMagicKey     = regexp.MustCompile(`(<h3 id=|href='#|\[)[A-Za-z0-9+/]{5}`)
)

func normalizePeerAPIDiagnostics(name, body string) (any, error) {
	switch name {
	case "env":
		var data struct {
			Hostinfo struct {
				OS, Machine string
			}
			UID  int
			Args []string
			Env  []string
		}
		if err := json.Unmarshal([]byte(body), &data); err != nil {
			return nil, err
		}
		if data.Hostinfo.OS == "" || data.Hostinfo.Machine == "" || len(data.Args) == 0 ||
			!slices.Contains(data.Env, "SUBSCALE_DIAGNOSTICS_TEST=visible") {
			return nil, fmt.Errorf("missing Hostinfo, argv or test environment variable")
		}
		return []any{data.Hostinfo, data.UID, "argv and environment present"}, nil
	case "metrics":
		return internalMetricStructure(body), nil
	case "interfaces":
		body = diagnosticIfIndex.ReplaceAllString(body, "${1}INDEX${2}")
		return diagnosticLinkLocal.ReplaceAllString(body, "fe80::LINK/64"), nil
	case "magicsock":
		lines := diagnosticMagicHeading.FindAllString(body, -1)
		for i, line := range lines {
			lines[i] = diagnosticMagicKey.ReplaceAllString(line, "${1}KEY")
		}
		slices.Sort(lines)
		return lines, nil
	}
	return body, nil
}
