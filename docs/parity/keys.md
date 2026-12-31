# WireGuard and DERP after a profile switch

A profile switch away and back used to stall a peer's reconnect for up to its 15 s rekey
timer. Two rules now match v1.104.7. wgengine's empty Reconfig only calls
wireguard-go's `SetPrivateKey`, which expires sending keypairs but keeps receive
keys and peers; our `stop()` runs `wg_expire_sending` to match, and WireGuard state
is rebuilt only for a new node key or at shutdown. A handshake initiation sent while
DERP reconnects must not be lost: Go buffers 32 writes per dialing region, and ours
keeps the latest WireGuard handshake message (at most 148 bytes) per region and sends
it on connect.

Measured after a hold, profile switch and switch back: reconnect to our server
took 200 ms-7.3 s without these rules (8 of 16 samples needed a SYN retransmit) and
200-400 ms in 42 of 48 samples with them, with 6 at 1.1-1.2 s; the reference took
100-200 ms.
Over 40 loaded rounds (SCENARIO_JOBS=32, 24 busy loops, every ssh_* and us-ssh
scenario, full build and router profile), the reference client logged a 5 s+
SSH connect stall in 166 of 1200 `ssh_check` variants without the rules and 0 of 1200
with them.

# TSMP disco key advertisement

As v1.104.7 (capability version 144), every keypair that starts sending, rekeys included,
carries a TSMP `'a'` message with our disco key to each peer that is not WireGuard-only
(`wg_send_priority`, wireguard-go's `SendPriorityMessage`; `engine_tsmp_priority`, magicsock's
`PriorityMessageForPeer`). An advertisement that arrives through the advertising peer's own
session makes its key the one disco uses for that peer (`magic_tsmp_disco_key`,
`HandleDiscoKeyAdvertisement`). A path keeps both keys, as `endpointDisco` does: control's
and the advertised one. A later control key leaves the advertised one in use, and a disco
message under the other key switches to it. Any change resets the path's trust, as
`changedActiveDiscoLocked` does. A restarted peer therefore finds a direct path before
control sends its new key. The second key costs 32 bytes per path (1,304 to 1,336), 8 KiB at
256 active peers, paid only for paths in use. `unit_wg_priority`, `unit_engine_tsmp` and
`unit_magic_endpoint` cover the trigger, the reference's bytes, the session check and the
key rules. Scenario `tsmp-disco-key` withholds all map updates from node0, restarts node1 and
shows both reaching each other directly.

Differences: the `magicsock_tsmp_disco_key_advertisement_*` client metrics and the `[v1]`
log lines are not kept. The advertised key lives on our path, which exists only for peers we
exchange packets with; when a path's slot goes to another peer, the key goes with it, and the
peer's next session advertises it again. The reference switches to the other key on a
CallMeMaybe, a relay allocation message, or a ping it can tie to the node; ours on any
message but a pong or one a peer relay carries.

# Node key rotation

`src/ipn/ipn_login.c` keeps the node keys as `controlclient.Direct` does: the saved key
(`persist.PrivateNodeKey`), the key it replaced (`OldPrivateNodeKey`) and the key a login is
trying (`tryingNewKey`). Control asks ipn for each registration's keys
(`control_cb.login_keys`, public keys only) and reports when it accepted them
(`login_accepted`); control never makes or keeps a private node key. As `doLogin`, a
registration makes a new key when the login is interactive (`up --force-reauth`,
`login`, LocalAPI `login-interactive`), when this client has seen its key expire in a
netmap, after control answered `NodeKeyExpired` or a `NodeKeySignature`, or when there is
no key. The old key it names is the saved key at the time; afterwards the saved
`OldPrivateNodeKey` is named in every registration, as the reference does. A follow-up of
an auth URL registers the pending key again. `doLoginOrRegen` retries once: a second
request for a new key is ignored (the poll keeps the saved key), and `NodeKeyExpired`
while already regenerating fails with "weird: regen=true but server says
NodeKeyExpired: nodekey:...".

The pending key lives only in `ipn_login.c`'s static state and is wiped when a new login,
a restart or a new profile drops it (a new key control has not settled stays; see [One node
key per login](#one-node-key-per-login)). Its auth URL goes with it: every control restart
(`Start`, a profile switch, logout, `reset-auth`) clears the URL, as `resetControlClientLocked`
calls `resetAuthURLLocked`, so `login-interactive` after `Start` begins a new login with a new
key and URL instead of re-sending one whose key is gone. A finished login and entering
Running clear it too. Every new URL goes to the client, as `setAuthURLLocked` pops it,
whether or not a `login-interactive` asked for it (an expired key's after `Start`). Accepted keys reach the state file with the next
netmap, as `LocalBackend` saves `Status.Persist`: an abandoned login leaves the saved key
in use and a restart registers it again. Like `Persist.Equals`, that save compares keys, not
their text, so a never-rotated node's all-zero `OldPrivateNodeKey` equals no key and its
first netmap after a restart saves nothing and sends no Prefs. A login whose netmap never arrives loses its new
key on restart, as the reference does. Logout registers the saved key and wipes them all.

Where ours and the reference differ: `OldPrivateNodeKey` is not saved before
the browser login; the reference saves it only with a netmap that arrives while the login is
pending (its map poll keeps running), so whether it is saved is a race, and ours (which
stops polling during the login) never saves it then. The key expiry trigger only fires on a
`Direct` that has seen the expiry; after `Start` (every `up` with flags) the reference
registers the expired key, gets `NodeKeyExpired` and then rotates, and so do we.

`Start` keeps the netmap, the engine and an expired key's NeedsLogin until the new client's
first netmap, as `LocalBackend.Start` does, whose engine status request moves a connected
node on to Running at once; so a pending `up --force-reauth` does not cut the node off. A
profile change still drops the netmap. Our daemon sends `Notify.SelfChange` (ID, StableID, Name, Key of the self node) with
each netmap, which `up --force-reauth` of either CLI waits for, and our `up` waits for a new
key as the reference does.

A key change reaches the engine with the netmap that carries it: WireGuard is rebuilt and
magicsock drops its DERP connections and paths (`SetPrivateKey`), and nothing else. A
same-key restart or profile switch keeps WireGuard sessions.

The harness patches testcontrol to settle a rotation as control does
(`harness/overlay/testcontrol_rotation.go`): a new key starts without the old one's
expiry, an expired `NodeKey` is `NodeKeyExpired` whatever `OldNodeKey` says, a candidate
for an unfinished rotation is dropped, and the old key is retired once the new one is
accepted. Scenario `key-rotation` (16 pairings, both CLIs on both daemons) records per
step the node key and control's last `OldNodeKey` as `key#N`, never their values:
`up --force-reauth` with an auth key and interactively, an abandoned login and a restart,
a key expired while running then `up`, a key expired while the daemon was down (control
answers `NodeKeyExpired`), a swap to the other daemon on the same state and back, and
logout with an interactive `login`. `unit_ipn_login` covers each trigger, the pending key
across an auth URL, abandonment, a restart and `NodeKeyExpired` twice, and, through the
backend with control faked, that a restart saves nothing and that a second interactive
login after `Start` gets its own key and URL.

## One node key per login

`LocalBackend.startLocked` calls `cc.Login` only when the profile has a node key or a config
file wants the node running (`confWantRunning`). An auth key alone, from `start`, the config
file or the `AuthKey` policy, waits for `login-interactive`. So `up --auth-key` on a node
that was never registered sends one registration: the interactive one, with a new key and
no `OldNodeKey`. Ours logs in at `Start` as `startLocked` does, so it never registers twice
for one `up` (a reused single-use key would make control refuse the second registration), so a daemon with only an `AuthKey` policy waits in NeedsLogin as the
reference does.

Deliberately stricter than the reference: a new key that control has not settled is offered
again in place of another new key. This covers a login superseded while its
registration is in flight, a retry after a transport failure or an error answer, and a control
restart on the same profile (a second `up` while the first waits, or `up` on a daemon whose
config file started a login). `doLogin` keeps `tryingNewKey` only across an auth URL. If a
registration is cancelled after it was sent, the next one makes a new key. A request control
had already processed then leaves a node that no daemon uses. The reference has that window
whenever two logins overlap on a node without an accepted key, so our extra rule never
applies where the reference sends a single registration. Control settles the key, and
reuse stops, when it answers it as accepted, an auth URL (a later interactive login then gets its own key
and URL, as before), `NodeKeyExpired`, or a `NodeKeySignature` to re-sign. Logging in with
the saved key, a profile change and shutdown also drop it. A login superseded by
`control_login` closes the connection, as `authRoutine`'s cancelled context does, so the old
attempt's answer is never read.

`unit_ipn_backend` runs `start` with an auth key and `login-interactive` in each order:
interactive before `start`'s registration is sent, while it is in flight, after control
accepted it, after it failed and was retried, and a second `up` while the first waits. Each
time control must be offered one key, with no `OldNodeKey`. The harness fails any scenario where, after an `up` or `login`, control
logged in a node that no daemon polls with within 10 s (`harness/scenario/stray_nodes.go`,
using the registrations testcontrol answered as logged in).

## Re-signing a rotated key on a locked tailnet

When control answers a registration with `NodeKeySignature`, the next registration carries
`tka_nks_resign` of it, made with the node's tailnet lock key (`tka.ResignNKS`): the old
signature itself when it already signs the new key, else a `SigRotation` of the new key
wrapping it, its chain first cut to the newest 15 node keys with every rebuilt link
re-signed. As in the reference, the cut counts node keys, not levels: a 15-key chain over a
credential is wrapped whole and the result, 17 levels deep, no longer decodes anywhere. A
failure sends no signature. The router build has no tailnet lock and, like the reference
built with `ts_omit_tailnetlock`, registers the new key unsigned.

The harness's testcontrol answers a rotation to a key without a signature the authority
accepts with the old key's signature, as control does, and keeps a re-signed one that
verifies. Scenario `lock-filter` ends with node0, signed with its own lock key as rotation
key, running `up --force-reauth`; both peers keep it without anyone signing the new key.
Over the scenario's eight pairings the rotating daemon is ours in some and the reference
in others, with peers of both kinds. Oracle op `tka_nks_sign` compares `ResignNKS` (the
same-key shortcut, nesting, the cut at 15 and undecodable input) and passes 3000 cases on
seeds 1-3.
