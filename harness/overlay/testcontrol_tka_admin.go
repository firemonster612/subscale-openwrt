// In-process Tailnet Lock authority changes used by scenarios.

package testcontrol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"

	"tailscale.com/tka"
	"tailscale.com/types/key"
	"tailscale.com/types/tkatype"
)

// LockTailnet enables tailnet lock with a genesis AUM trusting a new harness key, signs the
// given node keys and gives every node the tailnet-lock capability. It returns the head.
func (s *Server) LockTailnet(signed ...key.NodePublic) (tka.AUMHash, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tka.AUMHash{}, err
	}
	var ids [16]byte
	disablement := make([]byte, 32)
	if _, err := rand.Read(ids[:]); err != nil {
		return tka.AUMHash{}, err
	}
	if _, err := rand.Read(disablement); err != nil {
		return tka.AUMHash{}, err
	}
	state := tka.State{
		Keys:              []tka.Key{{Kind: tka.Key25519, Votes: 1, Public: pub}},
		DisablementValues: [][]byte{disablement},
		StateID1:          binary.LittleEndian.Uint64(ids[:8]),
		StateID2:          binary.LittleEndian.Uint64(ids[8:]),
	}
	genesis := tka.AUM{MessageKind: tka.AUMCheckpoint, State: &state}
	signAUM(&genesis, priv)
	storage := tka.ChonkMem()
	if err := storage.CommitVerifiedAUMs([]tka.AUM{genesis}); err != nil {
		return tka.AUMHash{}, err
	}

	h := s.tka()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range signed {
		if s.nodes[k] == nil {
			return tka.AUMHash{}, fmt.Errorf("cannot enable tailnet lock for unregistered node %v", k)
		}
	}
	h.priv, h.disablement = priv, disablement
	s.tkaStorage = storage
	s.grantTKALocked()
	for _, k := range signed {
		if err := s.signLocked(h, k); err != nil {
			return tka.AUMHash{}, err
		}
	}
	s.updateLocked("LockTailnet", s.nodeIDsLocked(0))
	return genesis.Hash(), nil
}

// SignNode gives a node a direct signature from the harness key, as `tailscale lock sign`;
// with a rotation key (the node's tlpub key), the node may re-sign it for a new node key.
func (s *Server) SignNode(k key.NodePublic, rotation ...byte) error {
	h := s.tka()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.signLocked(h, k, rotation...); err != nil {
		return err
	}
	s.updateLocked("SignNode", s.nodeIDsLocked(0))
	return nil
}

func (s *Server) signLocked(h *tkaHarness, k key.NodePublic, rotation ...byte) error {
	node := s.nodes[k]
	if node == nil {
		return fmt.Errorf("cannot sign unregistered node %v", k)
	}
	if len(h.priv) == 0 {
		return fmt.Errorf("LockTailnet has not created a harness signing key")
	}
	nodeKey, err := k.MarshalBinary()
	if err != nil {
		return err
	}
	sig := tka.NodeKeySignature{SigKind: tka.SigDirect, Pubkey: nodeKey,
		KeyID: []byte(h.priv.Public().(ed25519.PublicKey)), WrappingPubkey: rotation}
	sigHash := sig.SigHash()
	sig.Signature = ed25519.Sign(h.priv, sigHash[:])
	node.KeySignature = sig.Serialize()
	return nil
}

// AddLockKey trusts one more key with an AddKey AUM on the current head, signed by the
// harness key, and returns the new head.
func (s *Server) AddLockKey() (tka.AUMHash, error) {
	h := s.tka()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tka.AUMHash{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	authority, err := s.harnessAuthorityLocked(h)
	if err != nil {
		return tka.AUMHash{}, err
	}
	head := authority.Head()
	aum := tka.AUM{MessageKind: tka.AUMAddKey, PrevAUMHash: head[:],
		Key: &tka.Key{Kind: tka.Key25519, Votes: 1, Public: pub}}
	signAUM(&aum, h.priv)
	if err := authority.Inform(s.tkaStorage, []tka.AUM{aum}); err != nil {
		return tka.AUMHash{}, err
	}
	s.updateLocked("AddLockKey", s.nodeIDsLocked(0))
	return aum.Hash(), nil
}

// AddLockChain appends n AUMs signed by the harness key to the head: NoOps, except a
// checkpoint of the current state at position checkpoint. It returns the checkpoint's hash
// and the new head.
func (s *Server) AddLockChain(n, checkpoint int) (cp, head tka.AUMHash, err error) {
	h := s.tka()
	s.mu.Lock()
	defer s.mu.Unlock()
	authority, err := s.harnessAuthorityLocked(h)
	if err != nil {
		return cp, head, err
	}
	head = authority.Head()
	id1, id2 := authority.StateIDs()
	aums := make([]tka.AUM, n)
	for i := range aums {
		aums[i] = tka.AUM{MessageKind: tka.AUMNoOp, PrevAUMHash: append([]byte(nil), head[:]...)}
		if i == checkpoint {
			aums[i].MessageKind = tka.AUMCheckpoint
			aums[i].State = &tka.State{Keys: authority.Keys(), DisablementValues: [][]byte{h.disablement},
				StateID1: id1, StateID2: id2}
		}
		signAUM(&aums[i], h.priv)
		head = aums[i].Hash()
		if i == checkpoint {
			cp = head
		}
	}
	if err := authority.Inform(s.tkaStorage, aums); err != nil {
		return cp, head, err
	}
	s.updateLocked("AddLockChain", s.nodeIDsLocked(0))
	return cp, head, nil
}

func signAUM(aum *tka.AUM, priv ed25519.PrivateKey) {
	hash := aum.SigHash()
	aum.Signatures = []tkatype.Signature{{
		KeyID:     tkatype.KeyID(priv.Public().(ed25519.PublicKey)),
		Signature: ed25519.Sign(priv, hash[:]),
	}}
}

func (s *Server) harnessAuthorityLocked(h *tkaHarness) (*tka.Authority, error) {
	if s.tkaStorage == nil {
		return nil, fmt.Errorf("tailnet lock is not enabled")
	}
	if len(h.priv) == 0 {
		return nil, fmt.Errorf("LockTailnet has not created a harness signing key")
	}
	return tka.Open(s.tkaStorage)
}
