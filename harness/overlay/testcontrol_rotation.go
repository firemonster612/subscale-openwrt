// Node key rotation on a test tailnet, as control settles it. testcontrol_patch.py routes
// serveRegister's answer through rotationAnswered:
//   - A registration that rotates (OldNodeKey names a node control knows) gets a candidate
//     entry for the new key from upstream. While its answer is an auth URL, NodeKeyExpired
//     or an error, the candidate is dropped again: peers never see the node twice.
//   - Once control accepts the new key, the old key's entry is retired and every node gets
//     a netmap with the new key.
//   - On a locked tailnet, a new key without a signature the authority accepts is answered
//     with the old key's signature for the node to re-sign (testcontrol_tka.go).
//
// It also records each hostname's last registration keys, so scenarios can tell whether a
// node rotated without recording key material, records which node keys a registration
// logged in, so scenarios can find a node no daemon uses, and lets a scenario require
// interactive auth, expire a node key or remove a node while nodes run.

package testcontrol

import (
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// RegisterKeys is what a registration named: its NodeKey and OldNodeKey.
type RegisterKeys struct {
	NodeKey, OldNodeKey key.NodePublic
}

type rotationHarness struct {
	candidates map[key.NodePublic]bool // new keys this server cloned and not yet accepted
	last       map[string]RegisterKeys // by Hostinfo.Hostname
	loggedIn   map[key.NodePublic]bool // keys a registration was answered as logged in
}

// rotationLocked is the server's rotation state; s.mu must be held.
func (s *Server) rotationLocked() *rotationHarness {
	h := &s.subscale.rotation
	if h.candidates == nil {
		h.candidates = map[key.NodePublic]bool{}
		h.last = map[string]RegisterKeys{}
		h.loggedIn = map[key.NodePublic]bool{}
	}
	return h
}

// rotationCandidateLocked records that serveRegister cloned the old key's node for k.
func (s *Server) rotationCandidateLocked(k key.NodePublic) {
	s.rotationLocked().candidates[k] = true
}

func (s *Server) rotationAnswered(req *tailcfg.RegisterRequest, res *tailcfg.RegisterResponse) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.rotationLocked()
	if req.Hostinfo != nil {
		h.last[req.Hostinfo.Hostname] = RegisterKeys{req.NodeKey, req.OldNodeKey}
	}
	if res.Error == "" && res.AuthURL == "" && !res.NodeKeyExpired {
		h.loggedIn[req.NodeKey] = true
	}
	if req.OldNodeKey.IsZero() || req.OldNodeKey == req.NodeKey {
		return
	}
	candidate := h.candidates[req.NodeKey]
	delete(h.candidates, req.NodeKey)
	if res.Error == "" && res.AuthURL == "" && !res.NodeKeyExpired {
		s.tkaRotationLocked(req, res)
	}
	if res.Error != "" || res.AuthURL != "" || res.NodeKeyExpired || len(res.NodeKeySignature) > 0 {
		if candidate {
			delete(s.nodes, req.NodeKey)
			delete(s.users, req.NodeKey)
			delete(s.logins, req.NodeKey)
		}
		return
	}
	if _, ok := s.nodes[req.NodeKey]; !ok {
		return
	}
	delete(s.nodes, req.OldNodeKey)
	delete(s.users, req.OldNodeKey)
	delete(s.logins, req.OldNodeKey)
	s.updateLocked("KeyRotation", s.nodeIDsLocked(0))
}

// LastRegister is the keys of hostname's last registration, and whether it registered.
func (s *Server) LastRegister(hostname string) (RegisterKeys, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.rotationLocked().last[hostname]
	return k, ok
}

// LoggedInNodes is every node whose key a registration was answered as logged in.
func (s *Server) LoggedInNodes() []*tailcfg.Node {
	s.mu.Lock()
	defer s.mu.Unlock()
	var nodes []*tailcfg.Node
	for k := range s.rotationLocked().loggedIn {
		if n := s.nodes[k]; n != nil {
			nodes = append(nodes, n.Clone())
		}
	}
	return nodes
}

// SetRequireAuth turns interactive auth for new node keys on or off while nodes run.
func (s *Server) SetRequireAuth(require bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.RequireAuth = require
}

// ExpireNodeKey gives k's node a key expiry a minute ago and pushes the netmap.
func (s *Server) ExpireNodeKey(k key.NodePublic) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.nodes[k]
	if n == nil {
		return false
	}
	n.KeyExpiry = time.Now().Add(-time.Minute)
	s.updateLocked("ExpireNodeKey", s.nodeIDsLocked(0))
	return true
}

// RemoveNode deletes k's node and pushes the netmap to every remaining node.
func (s *Server) RemoveNode(k key.NodePublic) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.nodes, k)
	s.updateLocked("RemoveNode", s.nodeIDsLocked(0))
}

// ResumeAutomaticMapResponses lets later polls receive ordinary maps after raw test updates.
func (s *Server) ResumeAutomaticMapResponses(k key.NodePublic) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.suppressAutoMapResponses.Delete(k)
}
