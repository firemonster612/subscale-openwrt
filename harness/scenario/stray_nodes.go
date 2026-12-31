// After a login, every node control logged in must be one a daemon polls with: a node no
// daemon ever polls is a second node key one login registered and then dropped.

package scenario

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"subscale/harness/sys"
)

// strayNodes waits a few seconds for every logged-in node to poll, then names the ones that
// never did. A login that finished has polled already, so the wait only lets a slow poll in.
func (t *topology) strayNodes(ctx context.Context) error {
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var stray []string
	err := sys.WaitFor(wait, func() (bool, error) {
		nodes := t.control.LoggedInNodes()
		stray = stray[:0]
		t.mu.Lock()
		defer t.mu.Unlock()
		for _, n := range nodes {
			if t.maps[n.Key] == nil {
				stray = append(stray, fmt.Sprintf("%s (node %d)", n.Hostinfo.Hostname(), n.ID))
			}
		}
		return len(stray) == 0, nil
	})
	if err == nil || ctx.Err() != nil {
		return err
	}
	sort.Strings(stray)
	return fail("control logged in %s but no daemon polls with its key: a login registered a second node key", strings.Join(stray, ", "))
}
