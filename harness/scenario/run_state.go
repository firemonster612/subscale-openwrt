// What a scenario's setup and body see of one run, and the steps bodies share.

package scenario

import (
	"context"
)

// Pass scenarioRun to steps that use run state or record observations.
// Pass the target node explicitly when a step can run on different nodes.
type scenarioRun struct {
	ctx   context.Context
	t     *topology
	def   *scenarioDef
	name  string
	out   string // the variant's absolute output directory
	nodes []*node
	// extraPeers counts the synthetic peers setup registered beside the nodes.
	extraPeers int
	// nodeEnv is added to each standard node's daemon environment.
	nodeEnv   []string
	record    func(string, any)
	addresses []string // each node's IPv4 address, set by withAddresses
}

// command observes a tailscale command and fails the scenario on a nonzero exit.
func (r scenarioRun) command(n *node, args ...string) (string, error) {
	stdout, code, err := r.observe(n, args...)
	if err != nil {
		return stdout, err
	}
	if code != 0 {
		return stdout, fail("node%d tailscale %s exited %d", n.index, args[0], code)
	}
	return stdout, nil
}

// withAddresses discovers each node's IPv4 address into r.addresses, failing the
// scenario if a node has none, before running body.
func withAddresses(body func(scenarioRun) error) func(scenarioRun) error {
	return func(r scenarioRun) error {
		addresses, err := r.ipv4s()
		if err != nil {
			return err
		}
		r.addresses = addresses
		return body(r)
	}
}

func (r scenarioRun) ipv4s() ([]string, error) {
	addresses := make([]string, len(r.nodes))
	for _, n := range r.nodes {
		ip, err := n.ipv4(r.ctx)
		if err != nil {
			return nil, err
		}
		addresses[n.index] = ip
	}
	return addresses, nil
}

// recordControl records each node's Hostinfo and MapRequest flags as control saw them.
func recordControl(r scenarioRun) error {
	control := r.t.controlObservations()
	for _, n := range r.nodes {
		hostname := n.hostname()
		observation, ok := control[hostname]
		if !ok {
			return fail("control has no Hostinfo for %s", hostname)
		}
		r.record(hostname+".control", observation)
	}
	return nil
}

// addPeers registers count synthetic peers with control before the nodes start.
func (r *scenarioRun) addPeers(count int) {
	addSyntheticPeers(r.t.control, 1, count)
	r.extraPeers = count
}
