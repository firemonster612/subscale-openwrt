// Exercise preference-only filter updates with kernel traffic in both directions.

package scenario

import (
	"fmt"

	"subscale/harness/sys"
)

func init() {
	register(scenarioDef{name: "shields-up", nodes: 2, run: bodyRun(withAddresses(shieldsUp))})
}

func shieldsUp(r scenarioRun) error {
	nodes := r.nodes
	for _, enabled := range []bool{false, true, true, false} {
		// PATCH only ShieldsUp, so no netmap update is required to install it.
		if _, err := nodes[0].patchPrefs(r.ctx,
			fmt.Sprintf(`{"ShieldsUp":%t,"ShieldsUpSet":true}`, enabled)); err != nil {
			return fmt.Errorf("patch shields: %w", err)
		}
		for _, i := range []int{1, 0} {
			err := sys.InNetns(r.ctx, nodes[i].netns(),
				"ping", "-c", "1", "-W", "2", r.addresses[1-i]).Run()
			ok := err == nil
			r.record(fmt.Sprintf("shields=%t.node%d.kernel-ping", enabled, i), ok)
			if ok != (!enabled || i == 0) {
				return fmt.Errorf("shields=%t node%d kernel ping: success=%t: %v", enabled, i, ok, err)
			}
		}
	}
	return nil
}
