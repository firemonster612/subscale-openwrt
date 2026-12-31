# Prefs: set, get and up

Linux 1.104.7 has `get`, 24 set flags and 30 up flags including hidden flags.
`up --nickname` is login-only; `--unattended` is Windows-only. Hidden set flags
`remote-config` and `sync` are covered, as are non-default settings, implicit operator
retention, bare up and reset. Merged edits are validated atomically, including nested
AutoUpdate masks, SSH capability, profile collisions, exit-node conflicts and route host
bits. Internal fields are rejected; saved prefs preserve unknown members, indentation and
profile nicknames. Configuration locks and Linux managed preference policy are under
[Lifecycle](#lifecycle-config-file-and-linux-policy). Pref checks that depend on Funnel state or on platform-specific feature
restrictions are not applied. Auto-exit-node values are stored and evaluated by exit-node
selection. Recovery/error text keeps the 2 KiB CLI limit.
The LocalAPI and CLI share `IPN_MAX_ROUTES`. The packet filter can hold every
accepted prefix. The limit is 12,288 prefixes with app connectors and 258 with
that feature omitted.
`--advertise-tags` holds at most 256 bytes of tag JSON, so a single tag longer than about
248 characters fails with "advertised tags exceed CLI limit"; the reference has no limit.
Each tag is still checked as `tailcfg.CheckTag` does first, so an invalid tag of any length
gets the reference's error. A longer limit would grow every copy of the prefs.

| Stored pref with no running feature | Missing feature |
| --- | --- |
| RunWebClient | Web client |
| AppConnector.Advertise | App connector |
| AutoUpdate.Apply | Update installation |
| ForceDaemon | Windows unattended mode; no Linux effect in reference |
| AdvertiseServices | Serve/VIP services |

The active profile's `DriveShares` preference is managed through the Taildrive
CLI and LocalAPI. See [Taildrive share management](drive.md#share-management).

QR output is described in `docs/QR.md`. Running and approval JSON match.
`prefs-flags` checks all CLI/daemon pairings, LocalAPI validation and saved prefs.
Its eth0 forwarding offloads are configured identically for both TUN implementations.

`--report-posture` (`--posture-checking`) and `--remote-config` control
[posture and remote configuration over c2n](c2n.md#device-posture-and-remote-configuration).

# OAuth and workload identity

`up` and `login` resolve `tskey-client-` credentials from `--auth-key` or
`--client-secret`. When neither supplies a key, `--client-id` can exchange an
explicit `--id-token` or use `--audience` to obtain an identity from GitHub
Actions, GCP metadata, or AWS STS. AWS supports environment credentials and
EC2/ECS role credentials. AWS shared profiles, SSO and AWS Parameter Store
resolution are outside the C implementation.

The CLI uses verified HTTPS with 8 KiB request headers and 64 KiB responses.
OAuth and workload identity requests use HTTP/1.1 without gzip negotiation.
The servers also accept this transport when they support HTTP/2 or gzip.
The command has no HTTP proxy or redirect handling. Transport and malformed
response error wording can differ from Go's HTTP and OAuth clients.

The `up-oauth` scenario exercises both login commands, verifies attribute and
API errors, and signs in with keys minted by OAuth and workload identity. The
testcontrol overlay provides the token and key endpoints based on the pinned
client's wire requests. It also serves a GitHub Actions OIDC fixture. AWS and
GCP metadata services are not exercised by that scenario.

# Profiles

Profiles use the reference's `_profiles`, `_current-profile` and `profile-<id>` keys.
New empty profiles are transient. The startup key continues to identify the last saved
profile, including after creating an empty profile or deleting an inactive account.
The list is ordered by creation time, name and domain. Reauth reuses a matching
control/user or node identity, keeping its profile ID and creation time. Metadata
refreshes retain unknown profile fields and unknown nested user/network fields;
the existing statecheck and a focused profile test cover this preservation.

The reference has no profile-count limit. Saved profiles share the decoded state
arena reserved by `IPN_STATE_MAX`. The profile index buffer is capped separately
by `IPN_PROFILE_STATE_MAX`. `login` uses the `up` flow after creating a profile.

When a preference edit cannot be saved, the reference logs `failed to save new
controlclient state` and still answers the edit with success. Its store has no size limit, so
that only happens on a file error. Ours can also run out of room in the state arena, so it
answers the edit with HTTP 400 and that message, and keeps the previous preferences running.

The `profiles` scenario compares CLI text/JSON/errors and LocalAPI methods/JSON, checks
node keys and hostname prefs through switches, pings after every switch, and restarts
with the same state file through both daemon implementations. It also checks logout,
remove, and resetting authentication with two saved profiles. `all` runs the scenario
in all 16 CLI/daemon pairings across its two nodes, including cross-driving.
The permission and HEAD scenarios include both new endpoints and profile subpaths.

# Lifecycle, config file and Linux policy

`lifecycle` compares all four CLI/daemon pairings through real Unix sockets and
authenticated Noise requests. It covers lifecycle methods and permission errors,
mobile no-ops, ID tokens with the WIP gate and denied audiences, device attributes,
expiry updates, GRO forwarding changes, declarative configuration locks and reload,
and policy-authorized daemon shutdown. Its testcontrol overlay supplies the missing
identity and attribute routes and validates their methods, keys and capability version.

Linux loads `--syspolicy-file`, default `/etc/tailscale/syspolicy.json`. The source
is an immutable startup snapshot, including when `policy/` POST requests a reload.
The reference contains an environment store but never registers it on Linux. No
registry, env or live file-reload source is invented. JSON and HuJSON are bounded
to 16383 input bytes; the validated, compact policy snapshot is capped at 8192.
All registered policy keys are type-checked and exposed with their JSONFile origin.
Duration values use Go's canonical spelling. The CLI uses the shared command frame.

Policy applies hostname, control URL, incoming connections, unattended mode, DNS,
subnets, update choices, exit-node advertisement, forced exit selection and AlwaysOn.
Managed exit changes cannot disable a required exit node; permitted overrides retain
the manual choice. Suggestions honor AllowedSuggestedExitNodes, including an empty
allowlist. AlwaysOn checks decoded request reasons and ReconnectAfter schedules
a reconnection. The scenario forces hostname/DNS/shields/exit prefs, rejects managed
exit edits and a disconnect without a reason, and accepts a reasoned disconnect.
The omitted-syspolicy comparison checks policy endpoint and CLI removal.

`--config` loads alpha0 preferences through the existing MaskedPrefs codec, preserves
unspecified prefs, defaults Enabled/Locked to true, accepts optional files and auth-key
files, and reloads atomically. The pinned reload handler returns an empty 200 on load
errors. The config decoder validates `ServeConfigTemp` and ignores the decoded value,
matching v1.104.7. `StaticEndpoints` adds configured addresses to the advertised set
at startup and replaces them on reload, within the daemon's 16-endpoint limit.
`vm:user-data` uses the EC2 metadata token exchange and falls back to a tokenless
request if the token exchange fails. Each request is capped at 30 seconds, and
user-data uses the same 16 KiB buffer as files. The `aws` omission disables the
metadata source.

Mobile endpoints retain Linux's JSON validation and no-op responses. Go profiles
have no C equivalent: `pprof` deliberately serves the reference's unavailable-platform
503 text, gated by debug, and its write permissions are compared against Linux.
This is the requested stub, not Linux Go-profile payload parity.

Control requests share the existing four 4096-byte response slots, with a 30-second mutation
deadline.

The lifecycle runner checks and saves each process lifetime before restarting a daemon,
so configuration and policy restarts cannot hide an earlier RSS peak. Policy snapshots
use json/v2 escaping, including literal HTML characters, and scope paths normalize
their nested forms as the reference does. Both are explicit lifecycle fixtures.
