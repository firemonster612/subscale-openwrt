// Select stable status/control fields and normalize incidental CLI values.

package scenario

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"

	"tailscale.com/tailcfg"
)

func jsonText(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // Observations contain only JSON-compatible fields.
	}
	return string(b)
}

type peerStatus struct {
	HostName       string
	TailscaleIPs   []string
	Online         bool
	ExitNode       bool
	ExitNodeOption bool
}

type exitNodeStatus struct {
	ID           string
	Online       bool
	TailscaleIPs []string
}

// stableStatus selects the stable status subset, with peers in HostName order.
func stableStatus(raw string) (string, error) {
	s, err := decodeStatus(raw)
	if err != nil {
		return "", err
	}
	peers, err := sortedPeers(s.Peer, func(p nodePeerStatus) string { return p.HostName })
	if err != nil {
		return "", err
	}
	var self *peerStatus
	if s.Self != nil {
		self = &s.Self.peerStatus
	}
	stable := make([]peerStatus, len(peers))
	for i, p := range peers {
		stable[i] = p.peerStatus
	}
	return jsonText(struct {
		BackendState   string
		Self           *peerStatus
		ExitNodeStatus *exitNodeStatus `json:",omitempty"`
		Peers          []peerStatus
	}{s.BackendState, self, s.ExitNodeStatus, stable}), nil
}

// sortedPeers copies a status's peers in host name order and refuses a null peer.
func sortedPeers[P any](peers map[string]*P, hostName func(P) string) ([]P, error) {
	sorted := make([]P, 0, len(peers))
	for _, p := range peers {
		if p == nil {
			return nil, fmt.Errorf("status contains a null peer")
		}
		sorted = append(sorted, *p)
	}
	sort.Slice(sorted, func(i, j int) bool { return hostName(sorted[i]) < hostName(sorted[j]) })
	return sorted, nil
}

func stablePing(raw string, code int) string {
	if code != 0 || !strings.Contains(raw, "pong from") {
		return "failure"
	}
	if strings.Contains(raw, "via DERP(") {
		return "pong DERP"
	}
	if port.MatchString(raw) {
		return "pong direct"
	}
	return "pong"
}

type normalizer struct {
	labels labeller
	dir    string
	url    string
	host   string // Written as <host>.
}

// startHostname is the hostname this process started with, which a node reports as its own
// before login. A scenario that renames its worker later (router-contract) keeps its name.
// Unreadable, there is no hostname to hide.
var startHostname, _ = os.Hostname()

// newNormalizer normalizes the transcript of a run in dir against control at url.
func newNormalizer(dir, url string) normalizer {
	return normalizer{dir: dir, url: url, host: startHostname}
}

// labeller numbers values by first appearance, with a separate sequence per kind.
type labeller struct {
	labels map[string]string
	counts map[string]int
}

func (l *labeller) label(kind, value string) string {
	if label := l.labels[value]; label != "" {
		return label
	}
	if l.labels == nil {
		l.labels = make(map[string]string)
		l.counts = make(map[string]int)
	}
	l.counts[kind]++
	label := fmt.Sprintf("%s#%d", kind, l.counts[kind])
	l.labels[value] = label
	return label
}

var (
	keyPattern = regexp.MustCompile(`\b(nodekey|mkey|machinekey|discokey):[0-9a-fA-F]+\b`)
	timestamp  = regexp.MustCompile(`\b\d{4}[-/]\d{2}[-/]\d{2}[T ][0-9:.]+(?:Z|[+-]\d{2}:?\d{2})?`)
	duration   = regexp.MustCompile(`\b\d+(?:\.\d+)?(?:ns|µs|us|ms|s|m|h)\b`)
	port       = regexp.MustCompile(`(\b\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:]+\]):\d+`)
	pid        = regexp.MustCompile(`\b(pid[=: ]+)\d+\b`)
)

func (n *normalizer) identities(s string) string {
	s = strings.ReplaceAll(s, n.dir, "<run>")
	s = strings.ReplaceAll(s, n.url, "<control>")
	if n.host != "" {
		// Whole words only: a hostname can be a word that means something else elsewhere.
		s = regexp.MustCompile(`\b`+regexp.QuoteMeta(n.host)+`\b`).ReplaceAllString(s, "<host>")
	}
	s = keyPattern.ReplaceAllStringFunc(s, func(k string) string {
		kind, _, _ := strings.Cut(k, ":")
		if kind == "mkey" {
			kind = "machinekey"
		}
		return n.labels.label(kind, k)
	})
	return s
}

func (n *normalizer) text(s string) string {
	s = n.identities(s)
	s = timestamp.ReplaceAllString(s, "<time>")
	s = duration.ReplaceAllString(s, "<duration>")
	s = port.ReplaceAllString(s, "$1:<port>")
	s = pid.ReplaceAllString(s, "${1}<pid>")
	return strings.TrimSpace(s)
}

type controlObservation struct {
	Hostinfo    hostinfoView
	MapRequests []json.RawMessage
}

type hostinfoView struct {
	ExitNodeID  tailcfg.StableNodeID
	Hostname    string
	OS          string
	RequestTags []string
	RoutableIPs []netip.Prefix
	ShareeNode  bool
	ShieldsUp   bool
}

func (t *topology) controlObservations() map[string]*controlObservation {
	out := make(map[string]*controlObservation)
	for _, node := range t.control.AllNodes() {
		hi := node.Hostinfo.AsStruct()
		if hi == nil {
			continue
		}
		t.mu.Lock()
		flags := make([]string, 0, len(t.maps[node.Key]))
		for flagsJSON := range t.maps[node.Key] {
			flags = append(flags, flagsJSON)
		}
		t.mu.Unlock()
		sort.Strings(flags)
		requests := make([]json.RawMessage, 0, len(flags))
		for _, f := range flags {
			requests = append(requests, json.RawMessage(f))
		}
		out[hi.Hostname] = &controlObservation{
			Hostinfo: hostinfoView{
				ExitNodeID: hi.ExitNodeID, Hostname: hi.Hostname, OS: hi.OS,
				RequestTags: hi.RequestTags, RoutableIPs: hi.RoutableIPs,
				ShareeNode: hi.ShareeNode, ShieldsUp: hi.ShieldsUp,
			},
			MapRequests: requests,
		}
	}
	return out
}

// Retain ping's observable text while removing timings and transport races.
func stablePingText(raw string, derpOnly bool) string {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "pong from ") {
			continue
		}
		if at := strings.LastIndex(line, " in "); at >= 0 {
			line = line[:at] + " in <latency>"
		}
		if !derpOnly {
			if at := strings.Index(line, " via "); at >= 0 && !strings.Contains(line, " via TSMP ") && !strings.Contains(line, " via ICMP ") {
				end := strings.Index(line[at:], " in ")
				if end >= 0 {
					line = line[:at] + " via <path>" + line[at+end:]
				}
			}
		}
		lines[i] = line
	}
	return strings.Join(lines, "\n")
}
