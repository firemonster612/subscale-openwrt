// Tailnet lock on a test tailnet. testcontrol serves the TKA bootstrap, sync offer, init and
// sign endpoints; this overlay adds what a whole lock lifecycle needs. Where it changes
// upstream handlers rather than adding its own, testcontrol_patch.py calls into this file.
//   - EnableTailnetLock gives every node the tailnet-lock capability, so `tailscale lock
//     init` may run, and LockTailnet makes an authority trusting a harness key in-process,
//     with SignNode, AddLockKey and AddLockChain to change it.
//   - init/finish and sign push the new signatures to every node, as control does;
//     upstream stores them without telling anyone.
//   - sync/send (tkatest's handler, which testcontrol lacks) pushes a moved head.
//   - sign answers 400 for a node key control does not know, where upstream panics.
//   - affected-sigs lists the signatures a key authorizes.
//   - disable (which testcontrol lacks) checks the secret against the authority's
//     disablement values, drops the authority and pushes a netmap whose TKAInfo says lock is
//     disabled; bootstrap then answers with the secret, as control does for a node that
//     still has lock state.
//   - register keeps the NodeKeySignature a node sends with a wrapped auth key or a key
//     rotation when the authority verifies it, as control does (upstream drops it), records
//     the auth key it was sent, and gives a node that joins a tailnet with the tailnet-lock
//     capability that capability too.
//   - a rotation to a key without such a signature is answered with the old key's
//     signature, which the node re-signs, as control does.
// Bootstrap requests are counted so scenarios can tell a build without tailnet lock from a
// slow one.

package testcontrol

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"sort"

	"tailscale.com/tailcfg"
	"tailscale.com/tka"
	"tailscale.com/tstest/tkatest"
	"tailscale.com/types/key"
)

// tkaHarness is the overlay's tailnet-lock state. Server.mu guards every field.
type tkaHarness struct {
	priv        ed25519.PrivateKey // LockTailnet's signing key
	disablement []byte             // LockTailnet's disablement value
	bootstraps  int64
	disabled    []byte                    // the secret that last disabled lock, nil while enabled
	authKeys    map[key.NodePublic]string // the AuthKey each node registered with
	capable     bool                      // nodes have the tailnet-lock capability
}

// tka returns the server's harness state, registering the overlay's handlers the first time.
func (s *Server) tka() *tkaHarness {
	s.subscale.tkaOnce.Do(s.startTKA)
	return s.subscale.tka.Load()
}

// tkaStarted is the server's harness state, or nil before the first tka call.
func (s *Server) tkaStarted() *tkaHarness { return s.subscale.tka.Load() }

func (s *Server) startTKA() {
	h := &tkaHarness{authKeys: map[key.NodePublic]string{}}
	s.subscale.tka.Store(h)
	s.initMuxOnce.Do(s.initMux)
	s.mux.HandleFunc("/machine/tka/bootstrap", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		h.bootstraps++
		secret := h.disabled
		off := s.tkaStorage == nil && secret != nil
		s.mu.Unlock()
		if off {
			_, _ = tkatest.HandleTKABootstrap(w, r, tailcfg.TKABootstrapResponse{DisablementSecret: secret})
			return
		}
		s.serveTKA(w, r)
	})
	s.mux.HandleFunc("/machine/tka/init/finish", func(w http.ResponseWriter, r *http.Request) {
		s.serveTKAInitFinish(w, r)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.updateLocked("TKAInitFinish", s.nodeIDsLocked(0))
	})
	s.mux.HandleFunc("/machine/tka/sync/send", s.serveTKASyncSend)
	s.mux.HandleFunc("/machine/tka/sign", s.serveTKASignKnown)
	s.mux.HandleFunc("/machine/tka/affected-sigs", s.serveTKAAffectedSigs)
	s.mux.HandleFunc("/machine/tka/disable", s.serveTKADisable)
}

// tkaDisabled reports whether /machine/tka/disable turned lock off; MapResponse then sends
// TKAInfo.Disabled while control has no authority.
func (s *Server) tkaDisabled() bool {
	h := s.tkaStarted()
	if h == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return h.disabled != nil
}

func (s *Server) serveTKADisable(w http.ResponseWriter, r *http.Request) {
	var req tailcfg.TKADisableRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "decoding request: "+err.Error(), 400)
		return
	}
	h := s.tka()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tkaStorage == nil {
		http.Error(w, "tailnet lock is not enabled", 400)
		return
	}
	authority, err := tka.Open(s.tkaStorage)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if !authority.ValidDisablement(req.DisablementSecret) {
		http.Error(w, "incorrect disablement secret", 400)
		return
	}
	h.disabled = req.DisablementSecret
	s.tkaStorage = nil
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(tailcfg.TKADisableResponse{})
	s.updateLocked("TKADisable", s.nodeIDsLocked(0))
}

// grantTKALocked gives every node, and each that registers later, the tailnet-lock
// capability.
func (s *Server) grantTKALocked() {
	s.tka().capable = true
	for k := range s.nodes {
		s.grantNodeTKALocked(k)
	}
}

func (s *Server) grantNodeTKALocked(k key.NodePublic) {
	if s.nodeCapMaps == nil {
		s.nodeCapMaps = map[key.NodePublic]tailcfg.NodeCapMap{}
	}
	s.nodeCapMaps[k] = tailcfg.NodeCapMap{tailcfg.CapabilityTailnetLock: []tailcfg.RawMessage{}}
}

// EnableTailnetLock gives every node the tailnet-lock capability, so a node may initialize
// tailnet lock with `tailscale lock init`.
func (s *Server) EnableTailnetLock() {
	s.tka()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grantTKALocked()
	s.updateLocked("EnableTailnetLock", s.nodeIDsLocked(0))
}

// TKAHead is the head of control's authority, or zero without one.
func (s *Server) TKAHead() tka.AUMHash {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tkaStorage == nil {
		return tka.AUMHash{}
	}
	a, err := tka.Open(s.tkaStorage)
	if err != nil {
		return tka.AUMHash{}
	}
	return a.Head()
}

func (s *Server) serveTKASyncSend(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tkaStorage == nil {
		http.Error(w, "tailnet lock is not enabled", 400)
		return
	}
	authority, err := tka.Open(s.tkaStorage)
	if err == nil {
		before := authority.Head()
		err = tkatest.HandleTKASyncSend(w, r, authority, s.tkaStorage)
		if err == nil && authority.Head() != before {
			s.updateLocked("TKASyncSend", s.nodeIDsLocked(0))
		}
	}
	if err != nil {
		log.Printf("sync/send: %v", err)
	}
}

// serveTKASignKnown is upstream's serveTKASign, answering 400 rather than panicking for a
// signature that does not verify or names a node control does not know.
func (s *Server) serveTKASignKnown(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	var req tailcfg.TKASubmitSignatureRequest
	var sig tka.NodeKeySignature
	var nodeKey key.NodePublic
	if err == nil {
		err = json.Unmarshal(body, &req)
	}
	if err == nil {
		err = sig.Unserialize(req.Signature)
	}
	if err == nil {
		err = nodeKey.UnmarshalBinary(sig.Pubkey)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil || s.nodes[nodeKey] == nil || s.tkaStorage == nil {
		http.Error(w, "signature is not for a node of this tailnet", 400)
		return
	}
	authority, err := tka.Open(s.tkaStorage)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	signature, signed, err := tkatest.HandleTKASign(w, r, authority)
	if err != nil {
		return // tkatest answered
	}
	s.nodes[*signed].KeySignature = *signature
	s.updateLocked("TKASign", s.nodeIDsLocked(0))
}

func (s *Server) serveTKAAffectedSigs(w http.ResponseWriter, r *http.Request) {
	var req tailcfg.TKASignaturesUsingKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "decoding request: "+err.Error(), 400)
		return
	}
	s.mu.Lock()
	nodes := make([]*tailcfg.Node, 0, len(s.nodes))
	for _, n := range s.nodes {
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	var resp tailcfg.TKASignaturesUsingKeyResponse
	for _, n := range nodes {
		var sig tka.NodeKeySignature
		if len(n.KeySignature) == 0 || sig.Unserialize(n.KeySignature) != nil {
			continue
		}
		if id, err := sig.UnverifiedAuthorizingKeyID(); err == nil && bytes.Equal(id, req.KeyID) {
			resp.Signatures = append(resp.Signatures, n.KeySignature)
		}
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// tkaRegisteredLocked is serveRegister's step once the node exists: it records the auth key
// and keeps a NodeKeySignature the authority accepts.
func (s *Server) tkaRegisteredLocked(req *tailcfg.RegisterRequest) {
	h := s.tkaStarted()
	if h == nil {
		return
	}
	if req.Auth != nil {
		h.authKeys[req.NodeKey] = req.Auth.AuthKey
	}
	if h.capable {
		s.grantNodeTKALocked(req.NodeKey)
	}
	n := s.nodes[req.NodeKey]
	if len(req.NodeKeySignature) == 0 || s.tkaStorage == nil || n == nil {
		return
	}
	if authority, err := tka.Open(s.tkaStorage); err == nil &&
		authority.NodeKeyAuthorized(req.NodeKey, req.NodeKeySignature) == nil {
		n.KeySignature = req.NodeKeySignature
	}
}

// tkaRotationLocked asks a node rotating away from a signed key to re-sign it, by
// answering with the old key's signature, unless the new key already has one the
// authority accepts.
func (s *Server) tkaRotationLocked(req *tailcfg.RegisterRequest, res *tailcfg.RegisterResponse) {
	old, n := s.nodes[req.OldNodeKey], s.nodes[req.NodeKey]
	if s.tkaStorage == nil || old == nil || n == nil || len(old.KeySignature) == 0 {
		return
	}
	authority, err := tka.Open(s.tkaStorage)
	if err == nil && authority.NodeKeyAuthorized(req.NodeKey, n.KeySignature) != nil {
		res.NodeKeySignature = old.KeySignature
	}
}

// RegisteredAuthKey is the AuthKey control received when k registered, and whether it
// registered with one.
func (s *Server) RegisteredAuthKey(k key.NodePublic) (string, bool) {
	h := s.tkaStarted()
	if h == nil {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	authKey, ok := h.authKeys[k]
	return authKey, ok
}

// TKABootstraps counts /machine/tka/bootstrap requests since tailnet lock was first set up.
func (s *Server) TKABootstraps() int64 {
	h := s.tkaStarted()
	if h == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return h.bootstraps
}
