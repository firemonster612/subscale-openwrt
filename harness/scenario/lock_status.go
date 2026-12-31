// Poll the Tailnet Lock state shared by the lock scenarios.

package scenario

import (
	"context"
	"encoding/json"
	"time"

	"subscale/harness/sys"

	"tailscale.com/tka"
)

type lockStatusResponse struct {
	code int
	body string
	// lockOmitted is set when the daemon's build leaves out tailnet lock.
	lockOmitted bool
}

func (n *node) readLockStatus(ctx context.Context) (lockStatusResponse, error) {
	omitted, err := n.omits("tailnetlock")
	if err != nil {
		return lockStatusResponse{}, err
	}
	code, body, err := n.localAPIRequest(ctx, "GET", "/localapi/v0/tka/status", "")
	return lockStatusResponse{code: code, body: body, lockOmitted: omitted}, err
}

func (r lockStatusResponse) omitted() bool {
	return r.lockOmitted
}

func allLockOmitted(ctx context.Context, nodes []*node) (bool, error) {
	for _, n := range nodes {
		status, err := n.readLockStatus(ctx)
		if err != nil || !status.omitted() {
			return false, err
		}
	}
	return true, nil
}

func (l *lockNormalizer) syncHead(r scenarioRun) (tka.AUMHash, error) {
	head := r.t.control.TKAHead()
	l.label("aum", head.String())
	return head, awaitLockHead(r.ctx, r.nodes, head)
}

// lockHeadReached reports whether n's authority is at head, or n has no tailnet lock
// (a build without it answers 404).
func lockHeadReached(ctx context.Context, n *node, head tka.AUMHash) (bool, error) {
	status, err := n.readLockStatus(ctx)
	var st struct{ Head *[32]byte }
	if err != nil || status.omitted() {
		return status.omitted(), err
	}
	return status.code == 200 && json.Unmarshal([]byte(status.body), &st) == nil && st.Head != nil &&
		tka.AUMHash(*st.Head) == head, nil
}

// awaitLockHead waits until every node's authority is at head.
func awaitLockHead(ctx context.Context, nodes []*node, head tka.AUMHash) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	err := sys.WaitFor(ctx, func() (bool, error) {
		for _, n := range nodes {
			if ok, err := lockHeadReached(ctx, n, head); !ok || err != nil {
				return false, err
			}
		}
		return true, nil
	})
	if err != nil {
		return fail("lock head: %v", err)
	}
	return nil
}
