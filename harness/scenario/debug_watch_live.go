// Compare notifications triggered by control updates, Taildrop and prefs.

package scenario

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
)

func recordLiveNotify(r scenarioRun, n *node, mask ipn.NotifyWatchOpt, name string,
	trigger func() error, observe func(ipn.Notify) any) error {
	ctx, cancel := context.WithTimeout(r.ctx, 3*time.Second)
	defer cancel()
	r.ctx = ctx
	return recordLiveNotifyContext(r, n, mask, name, trigger, observe)
}

func recordLiveNotifyContext(r scenarioRun, n *node, mask ipn.NotifyWatchOpt, name string,
	trigger func() error, observe func(ipn.Notify) any) error {
	ctx := r.ctx
	conn, err := n.localAPIClient().raw(ctx, net.Dialer{})
	if err != nil {
		return err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, "GET",
		fmt.Sprintf("%s/localapi/v0/watch-ipn-bus?mask=%d", localAPIOrigin, mask), nil)
	if err != nil {
		return err
	}
	if err := req.Write(conn); err != nil {
		return err
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: watch returned %s", name, response.Status)
	}
	if err := trigger(); err != nil {
		return err
	}
	dec := json.NewDecoder(response.Body)
	for {
		var notify ipn.Notify
		if err := dec.Decode(&notify); err != nil {
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				r.record(name, nil)
				return nil
			}
			return fmt.Errorf("%s: %w", name, err)
		}
		if value := observe(notify); value != nil {
			r.record(name, value)
			return nil
		}
	}
}

func debugWatchLive(r scenarioRun) error {
	n, peer := r.nodes[1], r.nodes[0]
	ctx := r.ctx
	selfKey, err := n.nodeKey(ctx)
	if err != nil {
		return err
	}
	peerKey, err := peer.nodeKey(ctx)
	if err != nil {
		return err
	}
	peerNode := debugSelfNode(r.t, peerKey)
	if peerNode == nil {
		return fmt.Errorf("missing control peer")
	}
	install := func(response *tailcfg.MapResponse) func() error {
		return func() error {
			if !r.t.control.AddRawMapResponse(selfKey, response) {
				return fmt.Errorf("control rejected debug map")
			}
			return nil
		}
	}
	for _, mask := range []ipn.NotifyWatchOpt{ipn.NotifyPeerPatches, ipn.NotifyPeerChanges} {
		online := mask == ipn.NotifyPeerChanges
		response := &tailcfg.MapResponse{OnlineChange: map[tailcfg.NodeID]bool{peerNode.ID: online}}
		if online {
			response = &tailcfg.MapResponse{
				PeersChangedPatch: []*tailcfg.PeerChange{{NodeID: peerNode.ID, Online: &online}},
			}
		}
		if err := recordLiveNotify(r, n, mask, "debug.live-peer", install(response), func(msg ipn.Notify) any {
			for _, p := range msg.PeerChangedPatch {
				if p.NodeID == peerNode.ID && p.Online != nil && *p.Online == online {
					return map[string]any{"patch": *p.Online}
				}
			}
			for _, p := range msg.PeersChanged {
				if p.ID == peerNode.ID && p.Online != nil && *p.Online == online {
					return map[string]any{"full": *p.Online, "id": p.ID, "name": p.Name}
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	if err := recordClientMetrics(r, n, "peer-patch-metrics", func(name string) bool {
		return name == "controlclient_patch_online"
	}); err != nil {
		return err
	}
	const userID = 987
	if err := recordLiveNotify(r, n, ipn.NotifyPeerChanges, "debug.live-profile", install(&tailcfg.MapResponse{
		UserProfiles: []tailcfg.UserProfile{{ID: userID, LoginName: "notify@test.example", DisplayName: "Notify"}},
	}), func(msg ipn.Notify) any {
		if p := msg.UserProfiles[userID]; p.Valid() {
			return p.AsStruct()
		}
		return nil
	}); err != nil {
		return err
	}
	renamed := peerNode.Clone()
	renamed.Name = "renamed-peer.test."
	if err := recordLiveNotify(r, n, ipn.NotifyPeerPatches, "debug.live-upsert", install(&tailcfg.MapResponse{
		PeersChanged: []*tailcfg.Node{renamed},
	}), func(msg ipn.Notify) any {
		for _, p := range msg.PeersChanged {
			if p.ID == renamed.ID && p.Name == renamed.Name {
				return p.Name
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err := recordLiveNotify(r, n, ipn.NotifyPeerChanges, "debug.live-remove", install(&tailcfg.MapResponse{
		PeersRemoved: []tailcfg.NodeID{peerNode.ID},
	}), func(msg ipn.Notify) any {
		for _, id := range msg.PeersRemoved {
			if id == peerNode.ID {
				return id
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return debugWatchHealth(r, n)
}

func debugWatchHealth(r scenarioRun, n *node) error {
	ctx := r.ctx
	if err := recordLiveNotify(r, n, 0, "debug.live-health", func() error {
		_, err := n.patchPrefs(ctx, `{"SyncSet":true,"Sync":false}`)
		return err
	}, func(msg ipn.Notify) any {
		if msg.Health == nil {
			return nil
		}
		warning, ok := msg.Health.Warnings["sync-disabled"]
		if !ok {
			return nil
		}
		warning.BrokenSince, warning.ETag = nil, ""
		return warning
	}); err != nil {
		return err
	}
	return recordLiveNotify(r, n, 0, "debug.stopped-health", func() error {
		_, err := n.patchPrefs(ctx, `{"WantRunningSet":true,"WantRunning":false}`)
		return err
	}, func(msg ipn.Notify) any {
		if msg.Health == nil {
			return nil
		}
		warning, ok := msg.Health.Warnings["wantrunning-false"]
		if !ok || warning.Args["State"] != "Stopped" {
			return nil
		}
		warning.BrokenSince, warning.ETag = nil, ""
		return warning
	})
}
