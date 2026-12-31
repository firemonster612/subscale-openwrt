# App connectors

With `--advertise-connector`, a node reports `Hostinfo.AppConnector` to control. It
accepts the self node's `tailscale.com/app-connectors` attributes whose `connectors`
list includes `*` or one of the self node's tags. It advertises the policy's IP
prefixes and learns host routes from A and AAAA answers sent by PeerAPI DoH. It
matches exact domains and wildcard subdomains, follows CNAMEs back to the routed
domain, and honors the PeerAPI DNS access checks.

The `store-appc-routes` capability enables writes to the current profile's
`<profile>||_routeInfo` key. A connector reloads saved routes on startup and
re-advertises learned routes when necessary. The LocalAPI `GET /localapi/v0/appc-route-info`
endpoint returns the saved RouteInfo, or `{}` when the profile has none.
`tailscale appc-routes` uses that endpoint for the summary and the `--all` and
`--map` views. Its `-n` flag counts all advertised routes in preferences.
C2N `GET /appconnector/routes` reads the live domain map, including configured
domains without a learned address.

The `appconnectors` tag controls the connector and its daemon endpoints. The
reference always includes the CLI command, even when the daemon omits the tag.
The router keeps app connectors. Its existing `c2n` omission excludes the C2N
handler.

## Bounds

- `APPC_DOMAINS_MAX` holds 1,024 exact and discovered names. `APPC_WILDCARDS_MAX`
  holds 512 wildcard suffixes. Each name fits `DNSMSG_NAME_MAX` bytes. A full
  table logs once. A policy that would overflow either table is rejected, and
  a newly discovered name is skipped if its table is full.
- `APPC_LEARNED_MAX` holds 8,192 domain/address pairs, including addresses
  covered by policy routes. At capacity the daemon logs once and skips new
  pairs along with their advertisements.
- `APPC_CONTROL_MAX` holds 2,048 policy prefixes. A policy that exceeds it
  is rejected and logs once. With app connectors, `IPN_MAX_ROUTES` holds
  12,288 advertised prefixes, including manual and exit routes. If a new
  advertisement would exceed it, the daemon logs once and leaves it out of
  both the live route map and preferences.
- The DNS observer bounds CNAME storage by the maximum DNS message size of
  65,535 bytes. It drops malformed observations and still returns the upstream
  answer to the peer.
- The DNS observer validates the structure of all sections before learning any
  routes. Tailscale v1.104.7 stops at the end of the answer section and can learn
  routes from a reply with a truncated authority or additional section.
- `APPC_STORE_MAX` is derived from the table capacities and the longest escaped
  JSON names, addresses and prefixes. The shared `IPN_STATE_MAX` arena has room
  for a full RouteInfo and the profile's preferences. The daemon writes both
  together when it changes an advertisement and keeps the previous state if
  the write fails. LocalAPI streams saved RouteInfo. C2N serializes the live
  domain map into a memfd and sends it in control stream frames.
  The memfd's 4 MiB ceiling fits the largest map the live tables can hold.

## Conn25 state and PeerAPI

The `conn25` tag controls experimental app connector routing, LocalAPI
`GET /localapi/v0/conn25/state`, C2N `GET /conn25/state`, and PeerAPI
`POST /v0/connector/transit-ip`. The two state endpoints report whether control
configured conn25, the four IP pool capacities, and accepted registrations by
client IP, app and transit address. The router profile omits `conn25`.

Registration requires the requesting peer's grant for each app. The connector
checks the transit pool and address family, keys mappings by the client's
same-family tailnet IP, and expires them after an hour. Connector DoH requires
an advertised connector with the app's tag and the peer's app grant when the
legacy DNS policy does not already allow the request. The app limits the DNS
names it can forward.

On clients, app DNS suffixes use the highest-ranked online tagged connector
with a PeerAPI address. If none is available, DNS tries the next matching
suffix or default resolver. For exact and wildcard app matches, the client
follows CNAME chains, rewrites A and AAAA answers to magic IPs, removes IPv4
and IPv6 hints from HTTPS records, and drops answers to other question types.
It reserves magic and transit IPs per domain and destination, refreshes the
assignment on repeat queries, and queues new transit registrations to the
connector. The state endpoints show the assignments, expiry and pool usage.

The OS routes the configured magic address ranges into TUN. An acknowledged
registration installs a WireGuard host route for the transit address on the
connector's node key. The client translates magic destinations to transit
addresses and the connector translates transit destinations to real addresses.
Each side reverses its translation on replies. Unmapped magic addresses get a
local ICMP unreachable. An unknown transit address gets a TSMP rejection that
prompts the client to register it again.

Client and connector flows expire after five idle minutes at the next
three-minute sweep. The client reports active flow counts in its state and
holds address assignments while their flows are active. Each role holds 256
flows and evicts the least recently seen flow at capacity. The reference
allows 10,000 client flows and 100,000 connector flows.

The daemon accepts up to 32 apps, 63 bytes per app name, 8 KiB of normalized
domain names, 2 KiB of connector tags and 16 ranges per pool. Invalid or
oversized updates keep the previous active configuration. PeerAPI uses its
2 KiB request buffer and allows up to 32 entries per batch. Each role holds
up to 24 mappings. The client examines up to 64 records per address answer
and can queue 64 registrations. At capacity the client returns DNS SERVFAIL.
The connector returns code 1 and can still replace an existing mapping.

The `conn25` scenario compares state, registration and DNS behavior in all four
daemon pairings. It sends IPv4 and IPv6 TCP and UDP traffic through the
connector, including IPv6 link-local transit, then checks TSMP recovery after
a connector restart and magic route withdrawal. The by-name `conn25-expiry`
scenario waits out both flow tables to check that an active flow keeps its
original destination and an expired flow uses a replacement registration.

The `appc` scenario compares PeerAPI queries, Hostinfo and routes observed by
control, stored state before and after restart, CLI output, LocalAPI and C2N.
The mixed pairings run the connector on each implementation in turn.
