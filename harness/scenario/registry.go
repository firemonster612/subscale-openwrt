// Hold one definition per scenario, registered from the scenario's own file.

package scenario

import (
	"context"
	"fmt"
	"strings"
)

// scenarioDef is everything the runner, the variant matrix and the worker
// know about one scenario. Zero fields mean the common case.
type scenarioDef struct {
	name  string
	nodes int

	// run is how it runs: a standaloneRun, an idleRun, a bodyRun or a preparedRun.
	run scenarioMode

	// beforeUp runs before the nodes log in, for a scenario with a bodyRun or preparedRun.
	beforeUp func(r scenarioRun) error

	// setup changes control or the topology before any node starts.
	setup func(r *scenarioRun) error
	// blocked pairs of nodes have no direct path, so they meet over DERP or a peer relay.
	blocked [][2]int

	// node0 starts node0 in place of the standard daemon.
	node0 func(r *scenarioRun, impl pairing) (*node, error)
	// userspace lists the nodes that run with userspace networking.
	userspace []int
	// daemonArgs adds daemon flags to the nodes it names.
	daemonArgs map[int][]string
	// memoryState keeps every node's state in memory ("mem:") instead of a file.
	memoryState bool
	// prepareNode sets up each standard node before its daemon starts.
	prepareNode func(r *scenarioRun, n *node) error
	// sampleRef samples the reference daemons' memory too, for the report.
	sampleRef bool
	// desktopAtMax: a node whose daemon runs at UTS_LEVEL=max runs the desktop-tier build, and
	// its memory is checked against memory.Desktop.
	desktopAtMax bool

	// acceptDNS passes --accept-dns=true to every up.
	acceptDNS bool
	// upArgs adds flags to a node's up.
	upArgs func(r *scenarioRun, n *node) ([]string, error)

	// statusView projects `status --json` output; nil records the stable status subset.
	statusView func(raw string) (string, error)
	// pingView reduces `ping` output; nil records only success and path.
	pingView func(stdout string, code int) string
	// line returns one observation's transcript text from its raw JSON, or drops it;
	// nil records normalize(raw). Normalizing numbers keys by first appearance, so
	// a dropped line must not be normalized.
	line func(key, raw string, normalize func(string) string) (string, bool)

	// matrix and cross choose the implementation variants `all` compares with the reference.
	matrix variantMatrix
	cross  crossVariants
	// byName scenarios are slow or need a special build: `all` runs them only when named.
	byName bool
	// privateUTS gives the worker its own hostname, for a scenario that sets it.
	privateUTS bool
}

// scenarioMode is how a scenario runs. Its four types are the only implementations,
// so a definition names exactly one kind.
type scenarioMode interface{ scenarioMode() }

// standaloneRun owns its topology and its one node, and writes the transcript lines itself.
type standaloneRun func(ctx context.Context, impl pairing, out string, lines *strings.Builder) error

// idleRun runs once every daemon is ready, before any node logs in.
type idleRun func(r scenarioRun) error

// bodyRun runs once every node is up.
type bodyRun func(r scenarioRun) error

// preparedRun runs after setup, before any node starts, and returns the body to run
// once every node is up. What it builds for the body stays in the body's closure.
type preparedRun func(r *scenarioRun) (bodyRun, error)

func (standaloneRun) scenarioMode() {}
func (idleRun) scenarioMode()       {}
func (bodyRun) scenarioMode()       {}
func (preparedRun) scenarioMode()   {}

type variantMatrix int

const (
	// Each node with ours alone, then ours everywhere; a one-node scenario adds both cross pairings.
	matrixSingles variantMatrix = iota
	// Every non-empty subset of nodes with ours.
	matrixSubsets
	// All 15 non-reference combinations of the four pairings on two nodes.
	matrixPairings
)

type crossVariants int

const (
	crossNone crossVariants = iota
	// Also each cross pairing on node0 alone.
	crossNode0
	// Also each cross pairing on every node.
	crossEvery
)

// scenarios lists every definition in `list` and `all` order. Scenario files
// register in init, so file names fix the order.
var scenarios []*scenarioDef

func register(defs ...scenarioDef) {
	for _, def := range defs {
		if err := def.check(); err != nil {
			panic(err)
		}
		if _, err := lookupScenario(def.name); err == nil {
			panic(fmt.Sprintf("scenario %q registered twice", def.name))
		}
		scenarios = append(scenarios, &def)
	}
}

func (def *scenarioDef) check() error {
	_, standalone := def.run.(standaloneRun)
	_, body := def.run.(bodyRun)
	_, prepared := def.run.(preparedRun)
	switch {
	case def.name == "" || def.nodes < 1:
		return fmt.Errorf("scenario %q needs a name and at least one node", def.name)
	case def.matrix == matrixPairings && def.nodes != 2:
		return fmt.Errorf("scenario %q uses matrixPairings with %d nodes. Set nodes to 2 or use matrixSingles or matrixSubsets", def.name, def.nodes)
	case def.run == nil:
		return fmt.Errorf("scenario %q needs a run: a standaloneRun, idleRun, bodyRun or preparedRun", def.name)
	case def.beforeUp != nil && !body && !prepared:
		return fmt.Errorf("scenario %q has beforeUp without a bodyRun or preparedRun", def.name)
	case standalone && def.nodes != 1:
		return fmt.Errorf("standalone scenario %q must have one node", def.name)
	}
	return nil
}

func lookupScenario(name string) (*scenarioDef, error) {
	for _, def := range scenarios {
		if def.name == name {
			return def, nil
		}
	}
	return nil, fmt.Errorf("unknown scenario %q", name)
}
