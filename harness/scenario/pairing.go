// Name the two implementations and pair each node's CLI with its daemon.

package scenario

import (
	"fmt"
	"strings"
)

// implementation is where a CLI or daemon binary comes from: the pinned
// reference or ours.
type implementation int

const (
	refImpl implementation = iota
	oursImpl
)

func (i implementation) String() string {
	if i == oursImpl {
		return "ours"
	}
	return "ref"
}

func (i implementation) other() implementation {
	if i == oursImpl {
		return refImpl
	}
	return oursImpl
}

// pairing is the implementation of one node's CLI and of its daemon.
type pairing struct{ cli, daemon implementation }

var (
	refPair  = pairing{refImpl, refImpl}
	oursPair = pairing{oursImpl, oursImpl}
	// Cross pairings drive one implementation's daemon with the other's CLI,
	// which is how LocalAPI parity shows up as a transcript difference.
	crossPairs = []pairing{{refImpl, oursImpl}, {oursImpl, refImpl}}
	allPairs   = []pairing{refPair, oursPair, crossPairs[0], crossPairs[1]}
)

// String prints "ref" or "ours" for a single implementation, and a cross
// pairing as "ref-cli/ours-daemon", the command line's spelling.
func (p pairing) String() string {
	if p.cli == p.daemon {
		return p.cli.String()
	}
	return p.cli.String() + "-cli/" + p.daemon.String() + "-daemon"
}

// otherDaemon keeps the CLI and switches the daemon to the other implementation.
func (p pairing) otherDaemon() pairing {
	return pairing{p.cli, p.daemon.other()}
}

func parsePairing(s string) (pairing, error) {
	for _, p := range allPairs {
		if p.String() == s {
			return p, nil
		}
	}
	return pairing{}, fmt.Errorf("unknown implementation %q", s)
}

// parsePairings reads the command line's comma-separated list, one per node.
func parsePairings(list string, nodes int) ([]pairing, error) {
	names := strings.Split(list, ",")
	if len(names) != nodes {
		return nil, fmt.Errorf("scenario needs %d implementations, got %d", nodes, len(names))
	}
	pairs := make([]pairing, len(names))
	for i, name := range names {
		var err error
		if pairs[i], err = parsePairing(name); err != nil {
			return nil, err
		}
	}
	return pairs, nil
}

func pairingList(pairs []pairing) string {
	names := make([]string, len(pairs))
	for i, p := range pairs {
		names[i] = p.String()
	}
	return strings.Join(names, ",")
}

func repeat(p pairing, n int) []pairing {
	out := make([]pairing, n)
	for i := range out {
		out[i] = p
	}
	return out
}
