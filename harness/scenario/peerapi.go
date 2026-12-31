// Read the PeerAPI listeners advertised by a node and by control.

package scenario

import (
	"context"
	"strings"
	"time"

	"subscale/harness/sys"

	"tailscale.com/types/key"
)

func peerAPIPorts(ctx context.Context, t *topology, n *node) (map[string]uint16, key.NodePublic, error) {
	k, err := n.nodeKey(ctx)
	if err != nil {
		return nil, k, err
	}
	ports := map[string]uint16{}
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err = sys.WaitFor(wait, func() (bool, error) {
		node := t.control.Node(k)
		if node == nil {
			return false, nil
		}
		for _, service := range node.Hostinfo.Services().All() {
			ports[string(service.Proto)] = service.Port
		}
		return ports["peerapi4"] != 0 && ports["peerapi6"] != 0 && ports["peerapi-dns-proxy"] == 1, nil
	})
	return ports, k, err
}

func peerAPIURLs(ctx context.Context, n *node) ([]string, error) {
	st, err := n.statusWithoutPeers(ctx)
	if err != nil {
		return nil, err
	}
	var urls []string
	for _, u := range st.Self.PeerAPIURL {
		urls = append(urls, strings.TrimPrefix(u, "http://"))
	}
	if len(urls) == 0 {
		return nil, fail("no PeerAPI URL")
	}
	return urls, nil
}
