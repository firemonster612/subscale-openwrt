#!/usr/bin/env python3
"""Write testcontrol.go with the harness's changes to upstream MapResponse.

- PingRequests are delivered only on streaming map responses. Upstream pops a queued
  PingRequest for any map request, so it can land in a lite (Stream=false) response, whose
  body every client discards.
- Once /machine/tka/disable turned tailnet lock off (testcontrol_tka.go), the response says
  so with TKAInfo.Disabled. Upstream then sends no TKAInfo, and a client's map session keeps
  the last one it saw, so lock would stay on.
- MapResponse's TKAInfo carries the head of control's active chain, as control does.
  Upstream sends a head only while the store has exactly one, so after a retroactive
  revocation forks the chain no node would learn the new head.
- Register keeps the NodeKeySignature that a wrapped auth key gives a new node when the
  authority accepts it (testcontrol_tka.go), as control does; upstream drops it, so such a
  node would stay unsigned.
- Register settles a key rotation as control does (testcontrol_rotation.go): a new key
  starts without the old key's expiry, an expired NodeKey is NodeKeyExpired whatever
  OldNodeKey says, and the answer goes through the overlay, which retires the old key once
  the new one is accepted. Upstream keeps both keys, so peers would see the node twice.
- InteractiveAuthKey lets the router scenario exercise pending login and auth-key login
  on the same control server. Pending registrations do not consume a tailnet address.
- Server gains a field for the overlay's own state (testcontrol_extras.go).
- A map stream woken for an update waits while a scenario holds the node's updates
  (testcontrol_hold.go), so no netmap reaches the node in that window.
- ObserveStreamMap reports each ordinary streaming map after it is flushed, so the
  everyday memory check can wait for 15 seconds of map quiet without polling the daemon.
Usage: testcontrol_patch.py <upstream testcontrol.go> <output>
"""
import sys

PATCHES = [
    ("the generated legacy capabilities",
     "Capabilities:      slices.Collect(maps.Keys(capMap)),",
     "Capabilities:      slices.Sorted(maps.Keys(capMap)),"),
    ("the end of the Server struct",
     "\tonMapRequest func(nodeKey key.NodePublic)\n}\n",
     "\tonMapRequest func(nodeKey key.NodePublic)\n\n"
     "\tsubscale serverExtras // testcontrol_extras.go\n}\n"),
    ("the auth key options",
     "\tRequireAuthKey     string // required authkey for all nodes\n",
     "\tRequireAuthKey     string // required authkey for all nodes\n"
     "\tInteractiveAuthKey string // nodes without this key start an interactive login\n"),
    ("interactive auth before node allocation",
     "\t// On a key rotation (OldNodeKey set and known to s.nodes), stage\n",
     """\tif s.InteractiveAuthKey != "" {
\t\ts.mu.Lock()
\t\tif req.Auth != nil && req.Auth.AuthKey == s.InteractiveAuthKey {
\t\t\ts.nodeKeyAuthed.Make()
\t\t\ts.nodeKeyAuthed.Add(req.NodeKey)
\t\t}
\t\tauthed := s.nodeKeyAuthed.Contains(req.NodeKey)
\t\ts.mu.Unlock()
\t\tif !authed {
\t\t\tpath := "/auth/" + rands.HexString(20)
\t\t\ts.addAuthPath(path, req.NodeKey)
\t\t\tres := must.Get(s.encode(false, tailcfg.RegisterResponse{
\t\t\t\tMachineAuthorized: true,
\t\t\t\tAuthURL: s.BaseURL() + path,
\t\t\t}))
\t\t\tw.Write(res)
\t\t\treturn
\t\t}
\t}

\t// On a key rotation (OldNodeKey set and known to s.nodes), stage
"""),
    ("the PingRequest block in MapResponse",
     """\t// Consume a PingRequest at the head of the queue, if any.
\tif q := s.msgToSend[nk]; len(q) > 0 {
""",
     """\t// Consume a PingRequest at the head of the queue, if any.
\t// Subscale: only a streaming response reaches the client; it discards lite ones.
\tif q := s.msgToSend[nk]; req.Stream && len(q) > 0 {
"""),
    ("the node creation in serveRegister",
     """\t\ts.nodes[nk] = node
\t}
""",
     """\t\ts.nodes[nk] = node
\t}
\t// Subscale: keep a wrapped auth key's signature, as control does.
\ts.tkaRegisteredLocked(&req)
"""),
    ("the rotation candidate in serveRegister",
     """\t\t\tcloned.Key = req.NodeKey
""",
     """\t\t\tcloned.Key = req.NodeKey
\t\t\t// Subscale: a new key starts without the old one's expiry.
\t\t\tcloned.KeyExpiry = time.Time{}
\t\t\ts.rotationCandidateLocked(req.NodeKey)
"""),
    ("the expiry check in serveRegister",
     """\tif !nodeKeyExpired && req.OldNodeKey.IsZero() {
""",
     """\t// Subscale: an expired NodeKey, whatever OldNodeKey says.
\tif !nodeKeyExpired {
"""),
    ("the RegisterResponse in serveRegister",
     """\tres, err := s.encode(false, tailcfg.RegisterResponse{
\t\tUser:              *user,
\t\tLogin:             *login,
\t\tNodeKeyExpired:    nodeKeyExpired,
\t\tMachineAuthorized: machineAuthorized,
\t\tAuthURL:           authURL,
\t})
""",
     """\tanswer := tailcfg.RegisterResponse{
\t\tUser:              *user,
\t\tLogin:             *login,
\t\tNodeKeyExpired:    nodeKeyExpired,
\t\tMachineAuthorized: machineAuthorized,
\t\tAuthURL:           authURL,
\t}
\t// Subscale: settle a key rotation as control does.
\ts.rotationAnswered(&req, &answer)
\tres, err := s.encode(false, answer)
"""),
    ("the TKA head in MapResponse",
     """\t\theads, err := s.tkaStorage.Heads()
\t\tif err != nil {
\t\t\tlog.Printf("unable to get TKA heads: %v", err)
\t\t} else if len(heads) != 1 {
\t\t\tlog.Printf("unable to get single TKA head, got %v", heads)
\t\t} else {
\t\t\tres.TKAInfo = &tailcfg.TKAInfo{
\t\t\t\tHead: heads[0].Hash().String(),
\t\t\t}
\t\t}
""",
     """\t\t// Subscale: the active chain's head, also after a fork.
\t\tif authority, err := tka.Open(s.tkaStorage); err != nil {
\t\t\tlog.Printf("unable to open TKA state: %v", err)
\t\t} else {
\t\t\tres.TKAInfo = &tailcfg.TKAInfo{Head: authority.Head().String()}
\t\t}
"""),
    ("the TKAInfo block in MapResponse",
     """\t// If the server is tracking TKA state, and there's a single TKA head,
""",
     """\t// Subscale: after /machine/tka/disable, report tailnet lock as disabled.
\tif s.tkaStorage == nil && s.tkaDisabled() {
\t\tres.TKAInfo = &tailcfg.TKAInfo{Disabled: true}
\t}

\t// If the server is tracking TKA state, and there's a single TKA head,
"""),
    ("the update wake-up in serveMap",
     """\t\t\t\t\t// replaced by new poll request
\t\t\t\t\treturn
\t\t\t\t}
\t\t\t\tbreak keepAliveLoop
""",
     """\t\t\t\t\t// replaced by new poll request
\t\t\t\t\treturn
\t\t\t\t}
\t\t\t\ts.awaitUpdateRelease(ctx, req.NodeKey) // Subscale: HoldUpdates
\t\t\t\tbreak keepAliveLoop
"""),
    ("the map options in Server",
     "\tonMapRequest func(nodeKey key.NodePublic)\n",
     "\tonMapRequest func(nodeKey key.NodePublic)\n"
     "\tObserveStreamMap func(key.NodePublic) // called after an ordinary stream map is flushed\n"),
    ("the ordinary response in serveMap",
     """\t\t\tif err := s.sendMapMsg(w, compress, resBytes); err != nil {
\t\t\t\treturn
\t\t\t}
\t\t}
\t\tif !streaming {
""",
     """\t\t\tif err := s.sendMapMsg(w, compress, resBytes); err != nil {
\t\t\t\treturn
\t\t\t}
\t\t\tif streaming && s.ObserveStreamMap != nil {
\t\t\t\ts.ObserveStreamMap(req.NodeKey)
\t\t\t}
\t\t}
\t\tif !streaming {
"""),
]

src, out = sys.argv[1:]
text = open(src).read()
for what, old, new in PATCHES:
    if text.count(old) != 1:
        sys.exit(f"{src}: {what} changed upstream; update "
                 "harness/overlay/testcontrol_patch.py or drop the patch if upstream fixed it.")
    text = text.replace(old, new)
open(out, "w").write(text)
