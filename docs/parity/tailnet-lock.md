# Tailnet Lock

## Authority, sync and peer filtering

`src/tka/` ports `tka/`: AUMs, `NodeKeySignature`, `State.applyVerifiedAUM`, the chain
(`Open`, `Bootstrap`, `Inform`, fork resolution), `SyncOffer` and `MissingAUMs`, and `tka.FS`.
`src/ipn/ipn_tka*.c` ports what is needed from `ipnlocal/tailnet-lock.go` to stop accepting
unsigned peers on a locked tailnet: `initTKALocked` (the authority under
`<TailscaleVarRoot>/tka-profiles/<profile ID>`), `tkaSyncIfNeeded` (`/machine/tka/bootstrap`,
`sync/offer`, `sync/send` over Noise, with `MapRequest.TKAHead`), `tkaFilterNetmapLocked` with
its rotation tracker, and the `tailnet-lock` health (locked out, in-memory state). The
`tailnetlock` tag omits all of it, and the router profile omits the tag.

CBOR is our own subset (`tka_cbor.c`), not the firmware's libcbor, which the dev container
and the x86_64 builds lack. Decoding follows tka's strict fxamacker options and re-encodes
CTAP2-canonically, as `Unserialize` then `Serialize`, so hashes and signatures cover the
same bytes. A netmap filter (`netmap_set_filter`), one function that marks peers in a drop
bitmap `netmap_filter_run` owns, moves rejected peers from the published peer list onto a
hidden list (`netmap_hidden_peers`) that the next MapResponse still updates, so a later
signature or removal reaches them as in the reference's unfiltered map session.

Proof: oracle ops `tka_aum` (decode, canonical encoding, Hash, SigHash, StaticValidate, with
non-canonical, duplicate-key, tagged, indefinite and truncated inputs), `tka_sig` (direct,
rotation chains and credential-wrapped signatures, details included) and `tka_state` (random
update batches with forks through `Inform`, then head, keys, `SyncOffer` and `Open`) pass
3000 cases each on seeds 1-3, including inputs at and past our bounds, where the probe
answers `limit` (validity 2 in `tka_aum`) exactly when the reference side predicts it.
`unit_tka_store` checks the directory layout, the 128-AUM cap, and AUM files at the
8224-byte file limit (read), one byte over it and twice it (EFBIG, ASan-clean: a state file
another client wrote may be larger), `unit_tka_state` the key
metadata arena (ASan-clean at 4 x 512 and 1 x 3000 bytes) and a same-size UpdateKey in a full
arena, `unit_tka_chain` fork resolution and `MissingAUMs`, `unit_netmap_filter` hidden peers,
and `unit_ipn_tka` the fail-closed backend and the RPC busy rule with control's RPCs answered
in-process. Scenario
`lock-filter` passes all eight ref/ours combinations of three nodes: control locks the
tailnet with node0 and node1 signed; both drop node2, which keeps them and reports it is
locked out; the reference's `tka.FS` opens every node's state directory at control's head;
node0 restarts with the other implementation's daemon on its directory and still filters;
control adds a key and every node syncs it; node2 is signed and rejoins.
`check-omit-tailnetlock` runs the same scenario against the reference built with
`ts_omit_tailnetlock`: nothing is filtered and nothing is stored, in all eight combinations.
The test control server has no way to lock a tailnet except `tailscale lock init`, so
the overlay `harness/overlay/testcontrol_tka.go` adds `LockTailnet`, `SignNode`,
`AddLockKey`, a bootstrap counter, and `/machine/tka/sync/send` through `tkatest`'s handler.

Differences, by design or pending:
- Bounds the reference does not have: 64 trusted keys (it allows 512), 2048 bytes of key
  metadata per state,
  8 KiB per encoded AUM, 16 signatures per AUM, 128 stored AUMs, 32 sync-offer ancestors,
  replies of 24 KiB and requests of 12 KiB per sync RPC, and 16 KiB of in-memory store
  without a state directory. When one stops us from bootstrapping, opening the stored
  authority or completing a sync on a locked tailnet, we fail closed: no peer is published
  except `UnsignedPeerAPIOnly` ones, which lock does not cover, and health reports
  `Tailnet Lock is blocking every peer: this client's limit on <bound> was exceeded`, with
  `<bound>` one of `trusted keys (64)`, `key metadata (2048 bytes)`, `AUM size (8192 bytes)`,
  `signatures per AUM (16)`, `stored AUMs (128)`, `in-memory AUM storage`,
  `sync offer ancestors (32)`, `sync request size (12 KiB)` or `sync reply size (24 KiB)`.
  The authority stays at its old head and nothing of the batch is stored. The next sync that
  ends at control's head, or that builds or advances the authority even if a later step of
  it fails as it would for the reference, clears it. [Store compaction](#deeplink-parsing-and-store-compaction) runs after each
  sync and states the rule at the 128-AUM bound. The state directory is read once per
  profile, not again on each netmap while no authority is active.
- Failures the reference shares keep its behaviour: after a network or control error or a
  malformed AUM, a failed bootstrap publishes peers unfiltered and a failed sync keeps the
  old head, unless one of our bounds already closed the tailnet.
- Input no well-formed peer sends fails as invalid: more than 64 strings per metadata map,
  public keys over 32 bytes. Every peer is judged: the netmap holds at most `NETMAP_MAX_PEERS`
  (see [Peer limit](peers.md#peer-limit)).
- Until the first bootstrap answers, a locked tailnet's peers are held back; the reference
  fetches the bootstrap before publishing the netmap.
- The reference syncs before it filters and keeps its previous netmap meanwhile, since a
  missing update may remove a trusted key. Ours publishes the netmap at once, so while
  control names a head our authority lacks and no sync attempt for that head has ended, the
  filter keeps only peers the previous run kept with the same node key and that the authority
  still authorizes. The end of that attempt (up to date, advanced, failed, timed out, or
  behind a newer netmap) refilters without the restriction. A sync waits for a LocalAPI
  change ahead of it on the RPC helper, and each exchange ends within 30 s, so a head stays
  restricted for at most nine exchanges (4.5 min): the rest of a running sync, init's two and
  affected-sigs' one, and its own bootstrap, offer and send. `unit_ipn_tka` covers a kept
  peer, a changed node key, a new peer whose signer the update removes, and up-to-date and
  failed attempts behind a newer netmap. A bootstrap failing as above shows
  peers unfiltered, as the reference does without an authority.
- Node key signatures use OpenSSL's RFC 8032 Ed25519 for both direct and rotation
  signatures; the reference verifies direct ones with ZIP-215 (`ed25519consensus`). Only a
  trusted key's holder could make a signature one accepts and the other rejects; ours then
  fails closed.
- Rotation obsolescence applies to every published netmap; the reference applies it to full
  netmaps and checks delta upserts without it.
- `Inform` keeps the state of the previous update in a batch, the authority's head and
  storage, not every update's: a batch forking from an earlier update in the same batch fails.
  Control sends linear batches.
- `debug netmap` reads TKAInfo whenever tailnet lock or debug is built, as the reference's
  map session always does; a router without either does not parse it.
- Malformed CBOR outside what Go's decoder can emit (text keys matching a field name,
  byte arrays other than 32 bytes, unknown keys of 64 or more) may be accepted or rejected
  differently, always memory-safely.

## Read commands and endpoints

`tailscale lock` (no subcommand), `lock status [--json[=N]]` and `lock log [--limit N]
[--json[=N]]` follow `cmd/tailscale/cli/tailnet-lock.go`: the text in every state (not
enabled, signed with the node's signature, locked out with the `lock sign` hint, trusted keys
with `(self)` and pre-auth notes, filtered peers), `jsonoutput.SchemaVersion` (`--json=0` or
`=2` fail "unrecognised version"), `nlDescribeUpdate` per AUM kind with the tab-indented
`tka.AUM` JSON for kinds it has no text for, and the yellow header when stdout is a terminal
and `NO_COLOR` is unset (never with `colorable` omitted). LocalAPI `GET tka/status` writes
`ipnstate.TailnetLockStatus` and `GET tka/log?limit=N` `[]ipnstate.TailnetLockUpdate`, both
as `json.MarshalIndent` with a tab, streamed as debug's netmap is; other
methods get 405 "use GET", a bad limit 400 with strconv.Atoi's text, a log without an
authority 500 "reading log failed: tailnet-lock is not active". c2n `/debug/tka/log?limit=N`
(default 50, at most 1000) answers tslockjsonv1's `LogResponse`, 400 "tailnet lock not
active" without an authority, and 501 when `debug` is omitted, as `feature/tailnetlock`. The
`tailnetlock` tag drops the commands (the generated catalogue already does), both routes and
the c2n row. `tailscale status --json` has no Tailnet Lock fields in the reference;
`debug netmap`'s `TKAEnabled` and `TKAHead` already come from the map's TKAInfo.

The CLI reads the daemon's Go-shaped JSON, so either CLI drives either daemon, and decodes
each `Raw` AUM with `src/tka` (the CLI layer may include `tka`). `src/tka/tka_json.c`
writes every JSON form from the canonical CBOR (`tka` may include the `proto/json*.h` headers): the
signature and trusted keys of `tka/status`, `tka.AUM`, and tslockjsonv1's `LogMessage` that
`lock log --json` and c2n share. The log walks back from the head one stored AUM at a time
in the buffer bootstrap already owns; the daemon gains no `.bss`.

Proof: scenario `lock-cli` passes in the seven ref/ours node mixes and with each node's CLI
driving the other implementation's daemon (`ref-cli/ours-daemon`, `ours-cli/ref-daemon`):
`lock`, `lock status`, `--json`, `lock log`, `--json` on all three nodes of an unlocked
tailnet, then locked (node0 and node1 signed, node2 locked out, node2 filtered on the others),
then after `AddLockKey` reaches every node; plus argument and version errors, `--limit 0/1/5`,
raw `tka/status` and `tka/log` bodies and their error replies, and `lock log` under
`script(1)` for the colour codes. It normalizes only per-run values: node and lock keys and
AUM hashes by first appearance (`nodekey:<nodekey#1>`, `tlpub:<lockkey#1>`, `<aum#1>`, the
genesis and added heads numbered first), base64 strings (signatures, `Raw`, base64 keys),
disablement values, state IDs, the digits of `[32]byte` arrays, a node key's short form, and
terminal colour codes as `<SGR n>`. Scenario `c2n` adds `/debug/tka/log` unlocked and, after
control locks the tailnet, with a log entry (same normalization). `localapi-permissions` and
`localapi-head` include both routes. Op `tka_json` (random AUMs of every kind, metadata,
states and signatures nested up to four levels, against `encoding/json` of `tka.AUM`,
`tslockjsonv1.LogResponse` and `tka.NodeKeySignature`) passes 3000 cases on seeds 1-3.
`check-omit-tailnetlock` runs `lock-filter`, `lock-cli` and `c2n` against the reference built
with `ts_omit_tailnetlock`: unknown subcommand, 404 and "unknown c2n path" on both.

Differences and bounds:
- The `tka/status` and `tka/log` replies are written as the client reads. The CLI reads a
  reply of at most `CLI_RESPONSE_MAX`, so `lock log` shows at most about 75 AUMs of the
  8 KiB maximum size. A stored AUM that cannot be read ends the LocalAPI log with a 500.
- c2n `/debug/tka/log` answers 200 with the newest messages that fit its 16 KiB body, about
  20 add-key AUMs of 770 bytes, where the reference returns up to `limit`; the reply stays
  valid JSON; c2n replies are not streamed.
- Failing closed, a state the reference lacks: while one of our bounds keeps the authority
  from being built or brought up to date and every peer is dropped, `tka/status` reports
  `Enabled: true`, `NodeKeySigned: false`, the head, keys and state ID of the authority we
  have (null without one), the filtered peers, and last a `FailClosed` member holding the
  `tailnet-lock` health warning. `lock status` prints `Tailnet Lock is ENABLED.`, a blank
  line, that warning (`Tailnet Lock is blocking every peer: this client's limit on <bound>
  was exceeded`) and a blank line in place of the accessible or locked-out lines, then the
  key, trusted keys and filtered peers as usual; `--json` carries `Enabled` and
  `NodeKeySigned` without the warning. `lock log` shows the chain we have, or without one
  fails with that warning instead of "Tailnet Lock is not enabled". Every state the
  reference has prints as before. Proof: `test/ipn/unit_ipn_tka.c` (no authority, and a
  stale one) and `test/cli/unit_cli_lock.c`.
- A `NodeKeySignature` nested deeper than the 16 levels the reference's CBOR decoder
  accepts fails `lock status` with "decoding: node key signature nested deeper than 16
  levels"; no daemon can produce one. Filtered peers print every address the daemon sent.
- Key and hash fields wider than 64 bytes, which never verify, print cut to 64 bytes; a
  signature that does not decode shows as the zero signature, as the reference's when
  `Unserialize` fails before filling it.
- Filtered peers are listed in netmap order; the reference ranges over a Go map, so with two
  or more its order varies per call.

## Writes: init, sign, add, remove, local-disable

`tailscale lock init` (`--gen-disablements`, `--gen-disablement-for-support`, `--confirm`,
keys with `?votes` and `disablement:`/`disablement-secret:` values), `lock sign <node-key>
[<rotation-key>]` (with `file:` arguments), `lock add`, `lock remove [--re-sign=false]` and
`lock local-disable` follow `cmd/tailscale/cli/tailnet-lock.go`: every check, prompt, warning,
error and the not-trusted hint on stderr. LocalAPI `tka/init`, `tka/sign`, `tka/modify`,
`tka/affected-sigs` and `tka/force-local-disable` follow `ipn/localapi/tailnetlock.go`: write
access before the method (403 with each route's text, else 405 "use POST"), "invalid JSON
body", init's 403 without the tailnet-lock capability, each route's failure prefix and status,
and init answering with `tka/status`. The backend (`src/ipn/ipn_tka_change.c`,
`ipn_tka_init.c`) is `TailnetLockInit`, `Sign`, `Modify`, `AffectedSigs` and
`ForceLocalDisable` with their texts, over control's `/machine/tka/init/begin`,
`init/finish`, `sign`, `sync/send` (Interactive) and `affected-sigs`. Modify does not apply
its AUMs locally; the authority follows control's head through the next sync, as in the
reference. `lock local-disable` appends `"<StateID1>:<StateID2>"` to
`Persist.DisallowedTKAStateIDs` in the state file and removes the profile's `tka-profiles`
directory. `lock status` immediately reports lock off. The published peers and lock health
still reflect the last netmap. If a new netmap arrives first, `SetControlClientStatus` saves
the running control client's copy of `Persist`, which predates the local disable.
`tkaSyncIfNeeded` then bootstraps the authority, recreates the store, and applies signature
checks again. A restart after this netmap loads the restored store. A restart before the
netmap loads the saved disallowed ID into the new control client and refuses the bootstrap.

`src/tka/tka_build.c` makes the changes in the canonical encoding Go's `Serialize` writes:
`tka.Create`'s genesis (with `staticValidateCheckpoint`'s texts), the `UpdateBuilder`'s
AddKey, RemoveKey and Finalize checkpoint (every 50 AUMs), each signed as
`NLPrivate.SignAUM`, and SigDirect node key signatures with an optional wrapping
(rotation) key, as `lock sign` and init make them. Ed25519 signing uses the existing crypto
API (`crypto_ed25519_sign`, OpenSSL EVP); Ed25519 is deterministic, so the bytes are
libsodium's too. `tka_key_from_json` reads a JSON `tka.Key` into its canonical map, and
`tka_key_json` writes one.

The disablement KDF is needed by init: the reference CLI generates the secrets and sends
only `DisablementKDF` values, so ours computes it in the CLI process too, where its 16 MiB
is mapped for the call and unmapped after; the daemon never runs it. libsodium cannot
produce it: `crypto_pwhash_argon2i` has one lane and a 16-byte salt, and the reference uses
4 lanes and the 39-byte `disablementSalt`. Checked against Go for one secret: libsodium
gives `88c238b1...`, equal to Go's `argon2.Key` with one lane and the salt cut to 16 bytes,
not `DisablementKDF`'s `85b41d61...`. `src/tka/tka_kdf.c` ports Argon2i from
golang.org/x/crypto/argon2 (BSD-3-Clause), lanes run in turn, BLAKE2b from libsodium
(`crypto_blake2b_*`; the firmware OpenSSL has none).

Proof: oracle ops `tka_create` (genesis from JSON keys and values, with every validation
text, untrusted signers, over-limit states), `tka_update` (AddKey and RemoveKey batches with
their error texts after chains of 0-53 AUMs, so Finalize adds checkpoints) and
`tka_nks_sign` (direct signatures with and without a wrapping key, and the Pubkey, KeyID
and wrapping key that any signature claims, rotation chains included) pass 3000 cases on
seeds 1-3; `tka_kdf` passes 64 cases on seeds 1-3 (capped: each maps 16 MiB on both sides).
`unit_ipn_tka_change` covers the lease rule below. Scenario `lock-cli` runs the lock's
life: every write command and route refused while lock is off (and their argument errors),
init refused without the capability, the confirmation prompt, init by node0 trusting node0
and node1 (votes 2) with two secrets and the support secret, init again, node2 refused as
untrusted for sign and add, node1 signing an unknown node key (control's 400) and node2 with
node2's key as rotation key, node0 adding node2's key (and again: already exists), node2
signing node1, node0 refused removing its own key while re-signing and an unknown key,
removing node2's key re-signing node1, removing node1's key without re-signing (node2 is
locked out and filtered), and the last key refused. Node2 disables lock locally with updates
held, then receives a new netmap and restarts with the other implementation's daemon. A
second local disable followed directly by a restart checks that the saved ID prevents
bootstrap. The scenario compares health, peer connectivity, persisted state, daemon log
messages, and `lock status` and `lock log` in text and JSON. It runs in all ten pairings,
including either CLI driving the other daemon and mixes where the reference initializes
and ours signs, and the reverse.
`check-omit-tailnetlock` runs it against `ts_omit_tailnetlock`: every new command is an
unknown subcommand and every route 404 on both. `localapi-head` includes the new routes.

The test control server (`harness/overlay/testcontrol_tka.go`) gains `EnableTailnetLock`
(the capability), `TKAHead`, netmap pushes after init/finish, sign and a sync/send that
moves the head (upstream stores signatures without telling anyone), a sign handler that
answers 400 for an unknown node or a bad signature (upstream panics), and affected-sigs.

Changes and the control RPC: `ipn_tka_rpc.c` owns a lease on the one RPC helper. The sync
holds it for a whole sync, a write (init, sign, modify) or a read (affected-sigs) from when
it starts until it ends, RPC or not; waiters get it in the order they claimed, each bounded
by control's request timeout. A sync releases before it applies its outcome, so a change
that waited runs before the sync a netmap during that sync asks for, and a netmap during a
change syncs once the change ends. A read never blocks a write: a write that arrives during
affected-sigs waits for it. A second write while one is queued or running, or a second read
while one is, fails at once with 500, the route's prefix and "another tailnet lock change
is in progress"; the reference runs them concurrently. A change whose client goes away
answers nobody.

Differences and bounds:
- Request bodies: keys and values of one request are kept as at most 128 CBOR items in
  8 KiB; a RotationPublic over 32 bytes, a SupportDisablement over 64 or a disablement value
  over 64 is refused as "invalid JSON body" (the reference forwards them).
- init signs at most what fits one 12 KiB init/finish request (about 48 nodes) from a 24 KiB
  init/begin reply, and affected-sigs reads at most 24 KiB (about 100 signatures); past that
  the change fails with "this client's limit on sync request size (12 KiB) was exceeded" or
  the reply's.
- Transport failures read "resp: no reply from the control server" and undecodable replies
  "decoding JSON: unexpected reply", where Go prints its own error; a reply's status and body
  are reported as the reference does. affected-sigs' per-signature errors keep the
  reference's wording without Go's inner error.
- CLI: at most 64 keys and 64 disablement values (secrets included) per command, values of
  at most 64 bytes, 1024 signatures re-signed per removed key. A `file:` argument is read to
  its end; past 1023 bytes it fails with "read <path>: this client's limit of 1023 bytes was
  exceeded", where the reference reads any size and then rejects the text as a key.
- affected-sigs takes key IDs of at most 64 bytes (an ed25519 key ID is 32); a longer body
  gets the reference's 400 "reading body", which it sends past 2048 bytes.
- `Persist.DisallowedTKAStateIDs` holds 256 bytes of JSON, about five IDs; past that
  local-disable fails with "saving prefs: this client's limit on DisallowedTKAStateIDs (256
  bytes) was exceeded". local-disable removes the store two directory levels deep, which is
  all tka.FS writes.
- The CLI reports any LocalAPI 403 and 412 as client/local does, "Access denied: <message>"
  and "Preconditions failed: <message>", for every command (`tailscale serve` on an ETag
  mismatch: "sending serve config: Preconditions failed: etag mismatch").
- local-disable that cannot write the state file answers "saving prefs: could not write the
  state file" and keeps the authority, where the reference names Go's error.

- local-disable saves the refused state ID before it removes anything; `ipn_save_prefs`
  returns whether the store took the prefs, and a failed save keeps the authority and the
  in-memory list (`unit_ipn_tka_change`: a directory in place of the state file's `.tmp`).

- init's support disablement secret is decoded into the change's request buffer, which is
  wiped (`crypto_wipe`, OPENSSL_cleanse) whenever a change ends, fails to parse or is
  dropped; the signer's copy is wiped on every exit, and the CLI wipes init's secrets on
  every exit and every request body it posted. Releasing the RPC helper's lease wipes the
  bytes its requests and replies wrote, so the init/finish request does not keep it in
  base64 (the whole 24 KiB reply buffer after an exchange that ended without a reply, which
  control may have half-filled). `unit_ipn_tka_change` finds no copy of the secret, raw or
  base64, in `.bss` after init succeeds, fails at finish or at begin, or is refused.
  LocalAPI wipes the used part of each connection's request buffer when the request ends
  and when the connection closes (`unit_localapi_tka`).

## Disable, disablement-kdf and control's disablement

`tailscale lock disable <disablement-secret>` and `lock disablement-kdf <hex>` follow
`cmd/tailscale/cli/tailnet-lock.go`: parseTLArgs's prefix and hex errors, both usage texts,
and `disablement:%x` of the decoded secret's KDF, which the CLI computes, as the reference's
does. LocalAPI `tka/disable` takes the raw secret: write access before the method (403
"tailnet-lock modify access denied", else 405 "use POST"), then
`LocalBackend.TailnetLockDisable`: "tailnet-lock is not active", "incorrect disablement
secret" when the secret's KDF matches none of the authority's disablement values
(`ValidDisablement`), "no node-key: is tailscale logged in?", then control's
`/machine/tka/disable` with the head and the secret. Every failure answers 400 "tailnet-lock
disable failed: ...", as the reference's route does. The change table in
`src/ipn/ipn_tka_change.c` holds each route's failure status: init, sign, modify and
affected-sigs answer 500, disable 400 (local-disable, outside the table, already answered 400).

Control's disablement, as `tkaApplyDisablementLocked`: when the netmap's TKAInfo says lock is
off and the node has an authority, the sync fetches the bootstrap and checks its
DisablementSecret the same way. A match removes the profile's `tka-profiles/<id>` directory
and the authority, so peers are no longer filtered and the lock health clears. Anything else
logs `Disablement failed, leaving TKA enabled. Error: incorrect disablement secret` and the
sync goes on to its offer, as in the reference.

The daemon's KDF runs in a forked child (`src/ipn/ipn_tka_kdf.c`). The child maps the
KDF's 16 MiB, writes the 32-byte value to a pipe and exits. The loop's SIGCHLD reaps it (the
loop takes three SIGCHLD subscribers: DNS, SSH and this), a 30 s timer kills it, and it
dies with the daemon (`PR_SET_PDEATHSIG`). A child that fails, dies by a signal or times out
fails the change with "disablement KDF: failed", "killed by signal N" or "timed out after
30000 ms", or is logged by the sync as a failed disablement; lock stays on. The change or the
sync holds the control RPC helper's lease while its child runs, so a sync or another change
waits (a second write is refused, as before) and one child runs at a time. A client that
goes away while the child runs gets no answer; the change still ends. The child first closes
every inherited descriptor but its pipe's write end, so a socket or pipe the daemon closes
meanwhile sees EOF at once. Secrets are wiped (`crypto_wipe`) here: the child wipes its copy
of the secret and the value before it exits; LocalAPI wipes the request body (the raw secret)
when the request ends; the daemon wipes the change's request buffer when the change ends or
fails to parse (a partial decode included), the bootstrap reply when the lease is released,
and the stack buffer it decodes control's secret into on every exit, a failed decode included;
the CLI wipes its decoded secret on every exit. The reference runs the KDF inside its backend lock;
ours keeps serving while the child runs.

Differences and bounds:
- Secrets of at most 64 bytes; the reference's CLI makes 32-byte ones. A longer one through
  LocalAPI fails with "this client's limit on disablement secret size (64 bytes) was
  exceeded", where the reference computes the KDF and answers "incorrect disablement secret"
  unless a value matches. A longer one from control, or one that is not base64, is logged as
  a failed disablement and lock stays on. The CLI takes arguments of at most 64 bytes, as
  `lock init` does, and more than 64 `disablement:` arguments get our limit's text instead
  of the usage text.
- The child's failures above have texts of ours; the reference's KDF cannot fail.

Proof: `unit_ipn_tka_disable` runs the change and the sync with a fake KDF in the real forked
child and a 300 ms timeout: success (the secret reaches control and is wiped from `.bss`, raw
and as base64, when the change ends), a wrong secret, a pipe the daemon closes while the
child runs (EOF at once), a child that fails, one killed by
SIGKILL, one that hangs past the timeout, a secret over our bound, a netmap needing a sync
while the child runs (the sync waits, then runs), a second change refused meanwhile, a client
that goes away while the child runs (no answer, lease freed), and the sync's disablement with
a wrong secret (authority kept, offer sent) and the right one (authority removed, peers kept).
`unit_loop` covers the third SIGCHLD subscriber. Scenario `lock-disable` passes all ten
pairings (the seven ref/ours node mixes and either CLI driving the other daemon): `lock
disable` and `disablement-kdf` argument errors and values while lock is off, and the route's
405 and 400; node1 initializes lock trusting node0's and node1's keys; node0 removes node1's
key without re-signing, so all three nodes are locked out and filter every peer; a wrong
secret from the CLI and LocalAPI, after which lock is still on (`tka/status`, since the
reference lists two filtered peers in Go map order); with node2 stopped, node0 disables lock with a right secret,
node0 and node1 drop their state directories and see every peer, and node2 drops its own at
its first sync after it restarts; disabling again ("tailnet-lock is not active"); node0
locks the tailnet again with `lock init` and every node reaches the new head. The mixes cover
ours disabling a lock the reference initialized and the reverse.
`check-omit-tailnetlock` runs it against `ts_omit_tailnetlock` in all ten pairings: unknown
subcommands and 404 on both. `localapi-head` includes `tka/disable`. Op `tka_kdf` still
passes.

The test control server: `harness/overlay/testcontrol_patch.py` (renamed from
`testcontrol_stream_ping.py`) also makes MapResponse send `TKAInfo{Disabled: true}` once a
disable dropped control's authority; upstream sends no TKAInfo then, and a client's map
session keeps the last one it saw. `testcontrol_tka.go` adds `/machine/tka/disable`, which
checks `ValidDisablement`, drops the authority and pushes a netmap, and answers a bootstrap
with the secret while lock is off.

## revoke-keys, wrapped auth keys and deeplinks

`tailscale lock revoke-keys <key>...` (keys as `lock add` takes them, `--fork-from` as an AUM
hash in hex or base32), `--cosign <aum>`, `--finish <aum>` and both together (which submits
the AUM as given, not the co-signed one), `lock sign tskey-auth-...` and the deprecated `lock
tskey-wrap` follow `cmd/tailscale/cli/tailnet-lock.go`: parseTLArgs' errors, "missing
argument", "invalid fork-from hash: ...", "parsing hex: ...", the `%X` commands to run next
with `os.Args[0]`, "Recovery completed.", the wrap's usage, "provided key was already
wrapped", the fresh lock key trusted through `tka/modify` with its `purpose`,
`wrapper_stableid`, `wrapper_createtime` and `authkey_stableid` metadata, and each failure's
prefix over client/local's text. LocalAPI `tka/generate-recovery-aum`,
`cosign-recovery-aum`, `submit-recovery-aum` (403 "access denied") and `wrap-preauth-key`
(403 "tailnet-lock modify access denied") check write access before the method, answer
"invalid JSON for verifyRequest body", "decoding fork-from: tka.AUMHash.UnmarshalText: ...",
"decoding AUM" or "invalid JSON body" with 400, the backend's errors with 500 and no prefix,
an AUM as `application/octet-stream` and the wrapped key as text; `tka/verify-deeplink` (any
local client) answers `tka.DeeplinkValidationResult` as `MarshalIndent` with a tab. The
`wrap-preauth-key` and `verify-deeplink` routes have no CLI command in the reference either.

The backend is `TailnetLockGenerateRecoveryAUM`, `CosignRecoveryAUM` and `SubmitRecoveryAUM`
(`src/ipn/ipn_tka_recover.c`: "tailnet-lock is not active", "missing netmap: ...", "this node
has already signed this recovery AUM", "no node-key: ...", then control's `sync/send` with the
AUM's hash as head and Interactive false), `WrapPreauthKey` (`ipn_tka_wrap.c`, which logs
"Generated tailnet-lock credential signature using tlpub:...") and
`VerifySigningDeeplink` (`ipn_tka_status.c`), four of them rows of the change table. In
`src/tka`, `tka_revocation` is `MakeRetroactiveRevocation`: the current state without the
revoked keys as a checkpoint, forking from the AUM `findParentForRewrite` finds (back from the
head to the newest AUM whose state trusts none of the revoked keys and does trust ours, at
most the oldest AUM of the active chain), or from `--fork-from`; "no provided key is currently
trusted" and "cannot revoke all trusted keys". The reference keeps the current state, not
the state before the compromised key was used; only the parent comes from the past. The
checkpoint writer is shared with the UpdateBuilder's. `tka_wrap_authkey` and
`tka_authkey_sign` are the wrapped key `<key>--TL<credential>-<private key>` and
`DecodeWrappedAuthkey` with `SignByCredential`. `tka_deeplink_json` is `ValidateDeeplink`,
over the URL split described under [Deeplink parsing](#deeplink-parsing-and-store-compaction) (`src/tka/tka_deeplink_url.c`).

Wrapped auth keys at registration: `start` takes an auth key of up to 1023 bytes, as control's buffer, and at each login `ipn_tka_login` gives control
the key without its suffix and the `SigRotation` of our node key by the credential's key,
which `RegisterRequest.NodeKeySignature` carries. Without `tailnetlock` the key goes to control
whole and no signature is sent, as the reference's stub leaves it.

Proof: oracle ops `tka_revoke` (random chains with forks from `tka_state`'s generator, random
sets of trusted, untrusted, unknown, nil and odd-length key IDs, every key, `--fork-from` at
a chain AUM, zero or a random hash, our key trusted or not; the signed AUM, co-signed by a
chain key or by ours again; outcomes include "no provided key is currently trusted", "cannot
revoke all trusted keys" and "already signed"), `tka_authkey` (the wrapped string, and
decoding plus `SignByCredential` of wrapped keys with no suffix, no delimiter, bad base64,
direct and rotation signatures, private keys of 63 to 65 bytes and a second suffix) and
`tka_deeplink` (links `NewDeeplink`'s format makes under random state IDs, changed in their
scheme, host and port, user information, path, query, HMAC, fragment, or a raw byte) pass
3000 cases on seeds 1-3. Scenario `lock-revoke` passes all ten pairings: every new command
and route while lock is off; node0 initializes lock trusting node0 and node1, node1 adds
node2's key and signs node2; revoking an unknown key and every key; node0 generates the AUM
(the same bytes with `--fork-from` at the genesis, in hex and base32), may not co-sign it
again, node2 co-signs it and control refuses the submission (node2's key is not trusted at
the fork), node1 co-signs it and node0 finishes; every node reaches the new head and its
state directory opens there with the reference's `tka.FS`, trusts node0's and node2's keys,
and drops node2, whose signature was node1's; `lock`, `lock status`, `--json`, `lock log`,
`--json` on every node. node0 wraps an auth key; node2 starts again with no state and joins as
node3 with it: control receives the plain key, the other nodes keep node3, and its `lock
status` shows the rotation over the credential. Then deeplink rows: one node0's authority
made (the reference's `NewDeeplink` over node0's stored chain), a changed HMAC, scheme,
version, missing field, bad fragment escape and undecodable bodies. The mixes cover the
reference wrapping and ours joining, and the reverse. `check-omit-tailnetlock` runs it in all
ten pairings: unknown subcommands, 404 and the wrapped key sent whole on both.
`localapi-head` includes the five routes.

The test control server: `testcontrol_patch.py` makes MapResponse send the head of control's
active chain (upstream sends one only while the store has a single head, so after a fork no
node learned the new head) and has register call the overlay, which keeps a
`NodeKeySignature` the authority accepts (upstream drops it), records the auth key and gives
the tailnet-lock capability to nodes that join after lock was enabled.

Differences and bounds:
- `revoke-keys --cosign` or `--finish` without an argument fails with "missing argument,
  expected a recovery AUM in hex"; the reference panics. An AUM that does not decode fails
  with "decoding recovery AUM: the AUM does not decode", where Go names its CBOR error.
- The recovery routes and `wrap-preauth-key` are writes of the change queue: one at a time,
  behind a sync, as the other writes (the reference runs them concurrently). An AUM over 8 KiB or
  16 signatures, or a revocation whose checkpoint would be, fails with 500 and "this client's
  limit on AUM size (8192 bytes)/signatures per AUM (16) was exceeded"; key IDs over 64 bytes
  and a `ForkFrom` over 127 bytes are "invalid JSON for verifyRequest body". A failure reading
  the store while finding the fork point reads "finding parent: reading the AUM store
  failed".
- Control's error bodies are cut at 512 bytes; test control's refusal of an AUM
  prints the AUM in Go syntax and loses its tail.
- Wrapped keys: a `TSKey` with a NUL byte is "invalid JSON body", and a wrapped key over 1023
  bytes fails with "this client's limit on wrapped auth key size (1023 bytes) was exceeded".
  At login a suffix that does not decode is logged with texts of ours (Go names the byte
  offset); a private key that is not 64 bytes logs "doLogin: ed25519: bad private key: ..."
  and starts no login, where the reference's `ed25519.Sign` panics; a credential of another
  kind logs "doLogin: wrapped signature must be a credential, got ..." and starts no login,
  where the reference's login fails and retries.
- Secrets of wrapped keys: the credential's private key is wiped (`crypto_wipe`) on every
  exit, a failed decode included, where we copy it: `tka_authkey_sign`'s decoded key,
  `raw_unbase64`'s padded copy of its base64 text, `tka_wrap_authkey`'s key and text,
  `ipn_tka_wrap_run`'s answer once sent, `ipn_tka_login`'s key for control (which gets the key
  without its suffix), and LocalAPI `start`'s request and parser scratch once `ipn_start`
  returns or the body fails to decode. `ipn_tka_wrap_parse` wipes the lock key's text and
  bytes on every exit, a 400 included. Kept, as the reference keeps them: the backend's auth
  key for re-registration (`ipn_backend.authkey`), the config file's (`ipn_config_auth`, and
  the file's text until the next config or policy read) and the policy's (`ipn_policy_json`).
  `unit_tka_authkey`, `unit_ipn_tka_change` and `unit_localapi_tka` find no copy in `.bss`
  or in the stack the call left.
- Auth keys from `tailscaled --config` (`authKey`, inline or `file:`, trimmed as
  `strings.TrimSpace`) and the `AuthKey` policy carry up to 1023 bytes, as `start` and control

  A longer one fails the config load ("error loading config file", with the reason logged) or
  the policy load ("syspolicy: invalid ...: policy setting AuthKey"); the reference has no
  bound. `revoke-keys` prints every byte of the AUM the daemon returns, streamed in chunks.
- Deeplinks: a URL over 1024 bytes answers IsValid false with "this client's limit on
  deeplink size (1024 bytes) was exceeded". Malformed URLs: see [Deeplink parsing](#deeplink-parsing-and-store-compaction).

## Deeplink parsing and store compaction

`tka/verify-deeplink` does not port Go's `url.Parse`. `src/tka/tka_deeplink_url.c` reads
the scheme (`getScheme`, lower-cased) and stops there unless it is `tailscale`, then the host
after any user information, as written, and stops there unless it is `sign-device`. Only a
`tailscale://sign-device` URL gets url.Parse's checks: no control byte before the fragment,
`validUserinfo`, escapes that unescape in the user information, path and fragment, and
`EscapedPath`'s components (the raw path when it is validly encoded, else the second
component unescaped, as Go's re-escaped one is "v1" exactly then). The query is `Values.Get`
over `parseQuery`. A `tailscale://sign-device` URL url.Parse rejects answers IsValid false
with "invalid deeplink URL"; every other answer is the reference's.

So whether a URL is accepted matches the reference for every URL, and the error text does
for every URL url.Parse takes whose bytes are RFC 3986 characters and whose host is not
escaped. Elsewhere ours may answer "invalid deeplink URL" or the scheme or host error where
Go names url.Parse's error, or show a host as written where Go unescapes it.

Proof: op `tka_deeplink` passes 3000 cases on seeds 1-3, comparing the whole result except
for the URLs above, where only acceptance is compared and our acceptance of a URL the
reference refuses, or the reverse, fails. Its mutations add user information with `[`, `]`
and bad escapes, `HTTP` with `sign-device:1:2`, a host with `]`, paths the quirk decides
(`/v%31/x y` accepted, `/v%31/a%2Fb c` refused, `/v1/%00 x`), and control bytes and bad
escapes in the fragment. Scenario `lock-revoke`'s deeplink rows record a url.Parse failure as
`<malformed URL>` on both sides.

Store compaction follows `tkaSyncIfNeeded`: after a sync that succeeds (up to date at the
offer, or after sync/send), `tka_compact` runs `Authority.Compact` with `CompactionDefaults`
(24 AUMs back from the head, two weeks). `src/tka/tka_compact.c` ports `markYoungAUMs`,
`markActiveChain`, `markDescendantAUMs` and `markAncestorIntersectionAUMs` over the store's
index: each entry's parent, kind and commit time, with one retain byte and one parent index
per entry (392 bytes of stack), and no AUM read. The index holds each AUM's commit time,
`CreatedUnix`, else the file's mtime as `FS.CommitTime` falls back to; a memory store records
the time of each commit, as `tka.Mem`. `last_active_ancestor` is written first, then each AUM
Compact deletes is purged as `tka.FS` does it: its file is rewritten with `PurgedUnix` set
and the AUM and `CreatedUnix` kept, and nothing is deleted, so a store never shrinks on
disk; a memory store drops the AUM. The authority's oldest AUM becomes the new ancestor, as
`Authority.Compact` sets `oldestAncestor`, so sync offers end there. A compaction that fails
(where the reference's does: no checkpoint to compact to, a walk that reaches a genesis or a
purged parent) logs `[v1] TKA sync error: tka compact: ...` and changes nothing; the sync's
outcome stands. `FS.commit` keeps an existing file's `CreatedUnix` even when unset, and an
AUM committed again refreshes the index's commit time.

The pass purges the deepest AUM first, so each goes before its parent. After any prefix of
it, the only live AUMs whose parent is gone are ones compaction keeps, and the walk back
from a head ends where it ended before the pass or at the new ancestor, never between. A
kill or a failed write (each purge rewrites its file through a temporary one, so a full disk
can fail any of them) therefore leaves a store that opens at the same head and state, and
the next sync's compaction finishes the job. After a failed write the index holds what the
directory holds, and the authority's oldest AUM is recomputed as opening finds it. The
reference's `FS.PurgeAUMs` goes in map order: stopped below the ancestor, it can leave a
chain whose oldest reachable AUM is not a checkpoint and has its parent purged, and its
`Open` then fails on every start. We open such a store by finishing the purge: when the
chain back from `last_active_ancestor` (a checkpoint) ends at an AUM that is neither a
checkpoint nor a genesis and whose parent is absent, the AUMs below the ancestor on that
chain are purged, the ancestor's parent first, and the store opens at the ancestor. That is
the head and state the reference reaches once its pass completes, and the ones before the
pass: the ancestor was on the active chain when the pass began, a checkpoint carries the
whole state, and a store damaged this way takes only updates that extend its head (an
Inform that recomputes the chain fails on it in both implementations). Forks below the
ancestor are left for the next compaction.

At the bound: purged AUMs do not count, as the reference's scan skips them, so the 128 bound
is on live AUMs. When a sync's updates would pass it (or the 16 KiB of a memory store) and
they extend our head (the first update's parent is the head, each later one's the update
before it), the daemon compacts at its current head and, if that purged anything, informs
again; only then does it fail closed as before. The new head is then the batch's last
update, further from the checkpoint compaction keeps, so compacting at the old head first
purges nothing the batch needs and only what the reference's apply-then-compact purges, and
the compaction after the sync leaves the reference's store. A batch that forks is never made
room for. Its parent may lie before the compaction target, where compacting first purges it
and the fork can never apply. A fork after the target can still win and put the reference's
target further back than ours: one AUM forking after the 12th of a 32-AUM chain wins, and
the reference keeps all 33 AUMs where compacting first would keep 27. Such a sync fails
closed with the bound's health text and leaves the store as it was; the same sync succeeds
once the bound no longer stands in the way. A state directory holding more than 128 live AUMs
still fails closed on opening: compaction needs the head, which needs the index. A
reference daemon compacts after every sync, so it writes one only when more than 128 AUMs
are younger than two weeks or lie between the head and the checkpoint compaction keeps.

Proof: op `tka_compact` (chains of up to 128 AUMs that apply, with forks and at most 24
checkpoints so the sync offer fits our 32 ancestors, ages random or growing along the chain
and one in eight within a minute of MinAge either side but never on it, MinChain 1 to 24 and
MinAge an hour, a day or two weeks; after a successful compaction, a second one 0 to 2 MinAge
later with another MinChain; it compares each batch's Inform result and, for each
compaction, whether it fails, the last active ancestor, which AUMs survive, the head, keys
and sync offer after it, and the head after reopening) passes 3000 cases on seeds 1-3. On
seed 1, 2520 first compactions succeed and 729 of them purge; the second purges more in
about a third of the cases. One case in 32 runs ours on a directory store next to `cprobe`
in the build tree: purges rewrite files and the store is reopened from them after each
compaction, so the second starts from a store holding purged AUMs (25 such second
compactions purge on seed 1). The reference's Compact walks Go maps, so where kept
forks meet the active chain at the same depth the target can differ between runs; the op
compacts 16 copies and accepts any outcome among them (none of 3000 cases on seed 1 had
more than one). `unit_tka_compact` compacts a 40-AUM directory store back to its second
checkpoint: purged files keep their AUM with `PurgedUnix`, the store reopens with only live
AUMs at the same head and ancestor, a second compaction from files that say the AUMs are
recent fails as the reference's does and changes nothing, and a file without `CreatedUnix`
takes its mtime. It also reopens a 40-AUM directory store with a losing fork below the
target and stops the pass at each of its 17 writes (a failing `renameat`): only the target
has lost its parent, memory matches the directory, the store opens at the same head, state
and oldest AUM, and a later compaction completes; index order instead fails it. A store the
reference left with an AUM below the ancestor purged opens after the purge is finished, at
the same head. `unit_ipn_tka_bound` builds a month-old 32-AUM chain with a checkpoint 25 AUMs
before the head in the memory store and syncs over its bound: a fork before the checkpoint
and a winning fork after it each fail closed with nothing purged, then apply once the bound
is lifted, ending as a copy that applies and then compacts; three NoOps on the head compact
back to the checkpoint first and end at that copy's head, last active ancestor and AUMs. Scenario `lock-filter` gains two rounds after node2 rejoins: control
appends 30 AUMs with a checkpoint at the fourth; node0, stopped, has its live AUM files
backdated a month and restarts after control adds a key, compacts at that sync (28 live,
5 then 36 purged, each purged file holding its AUM), then restarts with the other
implementation's daemon on the same directory, which opens it at control's head and
filters as before; the reference's `tka.FS` opens every node's directory. Each round's
compaction is done by one implementation and opened by the other, both ways across the
eight pairings. The overlay adds `AddLockChain`. `check-omit-tailnetlock` runs it with
nothing stored.
