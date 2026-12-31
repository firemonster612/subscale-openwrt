// Statecheck's injected map transitions and the resulting LocalAPI status.

package scenario

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"subscale/harness/sys"
)

func checkIPNMaps(ctx context.Context, t *topology, n *node) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var nk key.NodePublic
	// Socket readiness and HaveNodeKey precede the first map. Self.PublicKey
	// stays zero until that map arrives; testcontrol cannot await a zero key.
	if err := sys.WaitFor(ctx, func() (bool, error) {
		var err error
		nk, err = n.nodeKey(ctx)
		return !nk.IsZero(), err
	}); err != nil {
		return err
	}
	if err := t.control.AwaitNodeInMapRequest(ctx, nk); err != nil {
		return err
	}
	self := t.control.Node(nk)
	if self == nil {
		return fmt.Errorf("missing IPN test node")
	}
	send := func(expiry time.Time, authorized bool) error {
		node := *self
		node.KeyExpiry, node.MachineAuthorized = expiry, authorized
		if !t.control.AddRawMapResponse(
			nk,
			&tailcfg.MapResponse{Node: &node, Peers: []*tailcfg.Node{}, DERPMap: &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{}}},
		) {
			return fmt.Errorf("could not inject self map")
		}
		return nil
	}
	waitState := func(want string) error {
		return sys.WaitFor(ctx, func() (bool, error) {
			s, err := n.status(ctx)
			return s.BackendState == want, err
		})
	}
	if err := send(time.Now().Add(-time.Hour), false); err != nil {
		return err
	}
	if err := waitState("NeedsLogin"); err != nil {
		return fmt.Errorf("expired key must precede machine authorization: %w", err)
	}
	if err := send(time.Now().Add(time.Hour), true); err != nil {
		return err
	}
	if err := waitState("Starting"); err != nil {
		return err
	}
	// A second update must not substitute map polling for engine connectivity.
	if err := send(time.Now().Add(time.Hour), true); err != nil {
		return err
	}
	if _, err := n.patchPrefs(ctx, `{"Hostname":"patched-node","HostnameSet":true}`); err != nil {
		return err
	}
	if err := sys.WaitFor(ctx, func() (bool, error) {
		node := t.control.Node(nk)
		return node != nil && node.Hostinfo.Valid() && node.Hostinfo.Hostname() == "patched-node", nil
	}); err != nil {
		return fmt.Errorf("hostname PATCH did not reach control: %w", err)
	}
	if err := checkAdvertisedRoutes(ctx, t, n, nk); err != nil {
		return err
	}
	authorized := *self
	authorized.KeyExpiry, authorized.MachineAuthorized = time.Now().Add(time.Hour), true
	if err := checkLargeStatus(ctx, t, n, &authorized); err != nil {
		return err
	}
	if s, err := n.status(ctx); err != nil || s.BackendState != "Starting" {
		return fmt.Errorf("no live engine connections: state=%s, %v", s.BackendState, err)
	}
	if err := send(time.Now().Add(time.Second), true); err != nil {
		return err
	}
	if err := waitState("NeedsLogin"); err != nil {
		return fmt.Errorf("key expiry between maps: %w", err)
	}
	if _, err := n.patchPrefs(ctx, `{"WantRunning":false,"WantRunningSet":true}`); err != nil {
		return err
	}
	if err := waitState("Stopped"); err != nil {
		return fmt.Errorf("WantRunning must precede key expiry: %w", err)
	}
	fmt.Println("PASS: key expiry, expiry timer, Starting without engine connections, Hostname and 256-route PATCH, 300-peer status")
	return nil
}

func checkAdvertisedRoutes(ctx context.Context, t *topology, n *node, nk key.NodePublic) error {
	// A subnet router's 256 routes, each as long as a prefix gets, reach control and the state file intact.
	routes := make([]netip.Prefix, 256)
	for i := range routes {
		routes[i] = netip.MustParsePrefix(fmt.Sprintf("fd7a:115c:a1e0:ab12:4843:cd96:6200:%04x/128", 0xff00+i))
	}
	patch, err := json.Marshal(map[string]any{"AdvertiseRoutes": routes, "AdvertiseRoutesSet": true})
	if err != nil {
		return err
	}
	if _, err := n.patchPrefs(ctx, string(patch)); err != nil {
		return fmt.Errorf("AdvertiseRoutes PATCH: %w", err)
	}
	if err := sys.WaitFor(ctx, func() (bool, error) {
		node := t.control.Node(nk)
		return node != nil && node.Hostinfo.Valid() && slices.Equal(node.Hostinfo.RoutableIPs().AsSlice(), routes), nil
	}); err != nil {
		return fmt.Errorf("256 routes did not reach control: %w", err)
	}
	var stored map[string][]byte
	var saved struct{ AdvertiseRoutes []netip.Prefix }
	if data, err := os.ReadFile(filepath.Join(n.dir, "state")); err != nil {
		return err
	} else if err := json.Unmarshal(data, &stored); err != nil {
		return err
	}
	if err := json.Unmarshal(stored[string(stored["_current-profile"])], &saved); err != nil || !slices.Equal(saved.AdvertiseRoutes, routes) {
		return fmt.Errorf("state file holds %d of 256 routes: %v", len(saved.AdvertiseRoutes), err)
	}
	return nil
}

// checkLargeStatus sends a map with 300 peers, each with its own user: LocalAPI
// returns all of them in json.Encoder's tab-indented form, and our CLI lists them.
func checkLargeStatus(ctx context.Context, t *topology, n *node, self *tailcfg.Node) error {
	const count = 300
	mr := &tailcfg.MapResponse{Node: self, DERPMap: &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{}}}
	for i := range count {
		ip := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 100, byte(i >> 8), byte(i)}), 32)
		user := tailcfg.UserID(1000 + i)
		mr.Peers = append(mr.Peers, &tailcfg.Node{
			ID: tailcfg.NodeID(1000 + i), StableID: tailcfg.StableNodeID(fmt.Sprintf("peer%d", i)),
			Name: fmt.Sprintf("peer%d.example.ts.net.", i), User: user,
			Key: key.NewNode().Public(), DiscoKey: key.NewDisco().Public(),
			Addresses: []netip.Prefix{ip}, AllowedIPs: []netip.Prefix{ip},
			Hostinfo:          (&tailcfg.Hostinfo{Hostname: fmt.Sprintf("peer%d", i), OS: "linux"}).View(),
			MachineAuthorized: true,
		})
		mr.UserProfiles = append(mr.UserProfiles, tailcfg.UserProfile{ID: user, LoginName: fmt.Sprintf("user%d@example.com", i),
			DisplayName: fmt.Sprintf("User %d", i)})
	}
	if !t.control.AddRawMapResponse(self.Key, mr) {
		return fmt.Errorf("could not inject the %d-peer map", count)
	}
	var body string
	var st nodeStatus
	if err := sys.WaitFor(ctx, func() (bool, error) {
		var err error
		if body, err = n.localAPI(ctx, localAPIStatusPath); err != nil {
			return false, err
		}
		st, err = decodeStatus(body)
		return err == nil && len(st.Peer) == count, nil
	}); err != nil {
		return fmt.Errorf("status with %d peers: %w", count, err)
	}
	var compact, indented bytes.Buffer
	if err := json.Compact(&compact, []byte(body)); err != nil {
		return err
	}
	if err := json.Indent(&indented, compact.Bytes(), "", "\t"); err != nil {
		return err
	}
	if indented.String()+"\n" != body || len(st.User) < count {
		return fmt.Errorf("status with %d peers: %d users, or not json.Encoder's tab-indented form", count, len(st.User))
	}
	stdout, stderr, code, err := n.cli(ctx, "status")
	if err != nil || code != 0 || strings.Count(stdout, ".example.ts.net") != count {
		return fmt.Errorf("our CLI's status with %d peers (%d bytes): exit %d, %v: %s", count, len(body), code, err, stderr)
	}
	return nil
}
