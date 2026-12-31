// Read the LocalAPI status fields the scenarios use to drive their next steps.

package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"subscale/harness/sys"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

const localAPIStatusPath = "/localapi/v0/status"

type nodeStatus struct {
	BackendState   string
	HaveNodeKey    bool
	Health         []string
	AuthURL        string
	ClientVersion  *tailcfg.ClientVersion
	Self           *nodePeerStatus
	ExitNodeStatus *exitNodeStatus
	Peer           map[string]*nodePeerStatus
	User           map[string]json.RawMessage

	raw string
}

type nodePeerStatus struct {
	peerStatus
	PublicKey   string
	ID          string
	DNSName     string
	Relay       string
	CurAddr     string
	PeerRelay   string
	Active      bool
	AllowedIPs  []string
	PeerAPIURL  []string
	CapMap      map[string]json.RawMessage
	SSHHostKeys []string `json:"sshHostKeys"`
}

func decodeStatus(raw string) (nodeStatus, error) {
	status := nodeStatus{raw: raw}
	err := json.Unmarshal([]byte(raw), &status)
	return status, err
}

func (n *node) status(ctx context.Context) (nodeStatus, error) {
	return n.fetchStatus(ctx, localAPIStatusPath)
}

func (n *node) statusWithoutPeers(ctx context.Context) (nodeStatus, error) {
	return n.fetchStatus(ctx, localAPIStatusPath+"?peers=false")
}

func (n *node) fetchStatus(ctx context.Context, path string) (nodeStatus, error) {
	raw, err := n.localAPI(ctx, path)
	if err != nil {
		return nodeStatus{raw: raw}, err
	}
	return decodeStatus(raw)
}

func (s nodeStatus) nodeKey() (key.NodePublic, error) {
	var publicKey key.NodePublic
	if s.Self == nil {
		return publicKey, fmt.Errorf("status has no self")
	}
	err := publicKey.UnmarshalText([]byte(s.Self.PublicKey))
	return publicKey, err
}

func (n *node) nodeKey(ctx context.Context) (key.NodePublic, error) {
	st, err := n.status(ctx)
	if err != nil {
		return key.NodePublic{}, err
	}
	return st.nodeKey()
}

// waitPeers polls n's status until done accepts it.
func waitPeers(ctx context.Context, n *node, timeout time.Duration, what string, done func(nodeStatus) bool) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var v nodeStatus
	err := sys.WaitFor(ctx, func() (bool, error) {
		stdout, _, code, err := n.cli(ctx, "status", "--json")
		if err != nil {
			return false, err
		}
		v = nodeStatus{}
		if code != 0 {
			return false, nil
		}
		v, err = decodeStatus(stdout)
		return err == nil && done(v), nil
	})
	if err != nil {
		return fail("node%d waiting for %s: state %s, %d peers, health %q: %v",
			n.index, what, v.BackendState, len(v.Peer), v.Health, err)
	}
	return nil
}
