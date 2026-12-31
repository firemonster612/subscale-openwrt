/* JSON shapes of the pinned Go types nested in ipn.Notify.
 * Field layouts from Tailscale, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "localapi/localapi_debug_notify.h"
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/key.h"
#include "base/lit.h"
#include "ipn/ipn_notify.h"
#include "localapi/localapi_internal.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

enum notify_kind {
    RAW,
    TEXT,
    INTEGER,
    BOOL,
    TIME,
    NODE_KEY,
    WG_STATE,
    OBJECT,
    ARRAY,
    MAP,
    VALUE_ARRAY,
    VALUE_MAP
};
enum notify_omit {
    KEEP,
    OMIT_ZERO,
    OMIT_EMPTY,
    OMIT_NIL
};
struct notify_type;
struct notify_field {
    const char *name;
    const struct notify_type *type;
    enum notify_omit omit;
};
struct notify_type {
    enum notify_kind kind;
    const struct notify_field *fields;
    const struct notify_type *item;
};

static const struct notify_type raw = {RAW, NULL, NULL}, text = {TEXT, NULL, NULL},
                                integer = {INTEGER, NULL, NULL}, boolean = {BOOL, NULL, NULL},
                                time_value = {TIME, NULL, NULL}, node_key = {NODE_KEY, NULL, NULL};
#define REQUIRED(name, type) {#name, &(type), KEEP}
#define OPTIONAL(name, type) {#name, &(type), OMIT_ZERO}
#define EMPTY(name, type) {#name, &(type), OMIT_EMPTY}
#define POINTER(name, type) {#name, &(type), OMIT_NIL}
#define SCHEMA(name, ...) \
    static const struct notify_field name##_fields[] = {__VA_ARGS__, {NULL, NULL, KEEP}}; \
    static const struct notify_type name = {OBJECT, name##_fields, NULL}
#define LIST(name, type) static const struct notify_type name = {ARRAY, NULL, &(type)}
#define MAP_OF(name, type) static const struct notify_type name = {MAP, NULL, &(type)}
#define ARRAY_VALUES(name, type) static const struct notify_type name = {VALUE_ARRAY, NULL, &(type)}
#define MAP_VALUES(name, type) static const struct notify_type name = {VALUE_MAP, NULL, &(type)}

LIST(strings, text);
LIST(ids, integer);
MAP_OF(raw_map, raw);

SCHEMA(location, OPTIONAL(Country, text), OPTIONAL(CountryCode, text), OPTIONAL(City, text),
       OPTIONAL(CityCode, text), OPTIONAL(Latitude, raw), OPTIONAL(Longitude, raw),
       OPTIONAL(Priority, integer));
SCHEMA(service, REQUIRED(Proto, text), REQUIRED(Port, integer), OPTIONAL(Description, text));
ARRAY_VALUES(services, service);
SCHEMA(tpm, OPTIONAL(Manufacturer, text), OPTIONAL(Vendor, text), OPTIONAL(Model, integer),
       OPTIONAL(FirmwareVersion, raw), OPTIONAL(SpecRevision, integer),
       OPTIONAL(FamilyIndicator, text));
SCHEMA(netinfo, POINTER(MappingVariesByDestIP, boolean), POINTER(WorkingIPv6, boolean),
       POINTER(OSHasIPv6, boolean), POINTER(WorkingUDP, boolean), POINTER(WorkingICMPv4, boolean),
       OPTIONAL(HavePortMap, boolean), POINTER(UPnP, boolean), POINTER(PMP, boolean),
       POINTER(PCP, boolean), OPTIONAL(PreferredDERP, integer), OPTIONAL(LinkType, text),
       EMPTY(DERPLatency, raw_map), OPTIONAL(FirewallMode, text));
SCHEMA(hostinfo, OPTIONAL(IPNVersion, text), OPTIONAL(FrontendLogID, text),
       OPTIONAL(BackendLogID, text), OPTIONAL(OS, text), OPTIONAL(OSVersion, text),
       POINTER(Container, boolean), OPTIONAL(Env, text), OPTIONAL(Distro, text),
       OPTIONAL(DistroVersion, text), OPTIONAL(DistroCodeName, text), OPTIONAL(App, text),
       POINTER(Desktop, boolean), OPTIONAL(Package, text), OPTIONAL(DeviceModel, text),
       OPTIONAL(PushDeviceToken, text), OPTIONAL(Hostname, text), OPTIONAL(ShieldsUp, boolean),
       OPTIONAL(ShareeNode, boolean), OPTIONAL(NoLogsNoSupport, boolean),
       OPTIONAL(RemoteConfig, boolean), OPTIONAL(WireIngress, boolean),
       OPTIONAL(IngressEnabled, boolean), OPTIONAL(AllowsUpdate, boolean), OPTIONAL(Machine, text),
       OPTIONAL(GoArch, text), OPTIONAL(GoArchVar, text), OPTIONAL(GoVersion, text),
       EMPTY(RoutableIPs, strings), EMPTY(RequestTags, strings), EMPTY(WoLMACs, strings),
       EMPTY(Services, services), POINTER(NetInfo, netinfo), EMPTY(sshHostKeys, strings),
       OPTIONAL(Cloud, text), POINTER(Userspace, boolean), POINTER(UserspaceRouter, boolean),
       POINTER(AppConnector, boolean), OPTIONAL(ServicesHash, text), OPTIONAL(PeerRelay, boolean),
       OPTIONAL(ExitNodeID, text), POINTER(Location, location), POINTER(TPM, tpm),
       POINTER(StateEncrypted, boolean));
SCHEMA(resolver, OPTIONAL(Addr, text), EMPTY(BootstrapResolution, strings),
       OPTIONAL(UseWithExitNode, boolean));
LIST(resolvers, resolver);
SCHEMA(node, REQUIRED(ID, integer), REQUIRED(StableID, text), REQUIRED(Name, text),
       REQUIRED(User, integer), OPTIONAL(Sharer, integer), REQUIRED(Key, node_key),
       OPTIONAL(KeyExpiry, time_value), OPTIONAL(KeySignature, text), OPTIONAL(Machine, text),
       OPTIONAL(DiscoKey, text), REQUIRED(Addresses, strings), POINTER(AllowedIPs, strings),
       EMPTY(Endpoints, strings), OPTIONAL(DERP, text), OPTIONAL(HomeDERP, integer),
       POINTER(Hostinfo, hostinfo), OPTIONAL(Created, time_value), OPTIONAL(Cap, integer),
       EMPTY(Tags, strings), EMPTY(PrimaryRoutes, strings), POINTER(LastSeen, time_value),
       POINTER(Online, boolean), OPTIONAL(MachineAuthorized, boolean), EMPTY(Capabilities, strings),
       EMPTY(CapMap, raw_map), OPTIONAL(UnsignedPeerAPIOnly, boolean), OPTIONAL(ComputedName, text),
       OPTIONAL(ComputedNameWithHost, text), OPTIONAL(DataPlaneAuditLogID, text),
       OPTIONAL(Expired, boolean), POINTER(SelfNodeV4MasqAddrForThisPeer, text),
       POINTER(SelfNodeV6MasqAddrForThisPeer, text), OPTIONAL(IsWireGuardOnly, boolean),
       OPTIONAL(IsJailed, boolean), EMPTY(ExitNodeDNSResolvers, resolvers),
       OPTIONAL(StableTailnetID, text));
LIST(nodes, node);
SCHEMA(patch, REQUIRED(NodeID, integer), OPTIONAL(DERPRegion, integer), OPTIONAL(Cap, integer),
       EMPTY(CapMap, raw_map), EMPTY(Endpoints, strings), POINTER(Key, node_key),
       OPTIONAL(KeySignature, text), POINTER(DiscoKey, text), POINTER(Online, boolean),
       POINTER(LastSeen, time_value), POINTER(KeyExpiry, time_value));
LIST(patches, patch);
SCHEMA(profile, REQUIRED(ID, integer), REQUIRED(LoginName, text), REQUIRED(DisplayName, text),
       OPTIONAL(ProfilePicURL, text), EMPTY(Groups, strings));
MAP_OF(profiles, profile);
MAP_VALUES(status_users, profile);

static const struct notify_type wg_state = {WG_STATE, NULL, NULL};
SCHEMA(peer_state, REQUIRED(PeerWireGuardState, wg_state),
       REQUIRED(PeerWireGuardStateAt, time_value));
MAP_VALUES(peer_states, peer_state);
SCHEMA(peer_lite, REQUIRED(NodeKey, node_key), REQUIRED(TxBytes, integer),
       REQUIRED(RxBytes, integer), REQUIRED(LastHandshake, time_value));
MAP_VALUES(live_peers, peer_lite);
SCHEMA(engine, REQUIRED(RBytes, integer), REQUIRED(WBytes, integer), REQUIRED(NumLive, integer),
       REQUIRED(LiveDERPs, integer), REQUIRED(LivePeers, live_peers));

SCHEMA(client_version, OPTIONAL(RunningLatest, boolean), OPTIONAL(LatestVersion, text),
       OPTIONAL(UrgentSecurityUpdate, boolean), OPTIONAL(Notify, boolean),
       OPTIONAL(NotifyURL, text), OPTIONAL(NotifyText, text));
SCHEMA(tailnet, REQUIRED(Name, text), REQUIRED(StableID, text), REQUIRED(MagicDNSSuffix, text),
       REQUIRED(MagicDNSEnabled, boolean));
SCHEMA(exit_node, REQUIRED(ID, text), REQUIRED(Online, boolean), REQUIRED(TailscaleIPs, strings));
SCHEMA(dns_record, REQUIRED(Name, text), OPTIONAL(Type, text), REQUIRED(Value, text));
ARRAY_VALUES(dns_records, dns_record);
SCHEMA(peer, REQUIRED(ID, text), REQUIRED(NodeID, integer), REQUIRED(PublicKey, node_key),
       REQUIRED(HostName, text), REQUIRED(DNSName, text), REQUIRED(OS, text),
       REQUIRED(UserID, integer), OPTIONAL(AltSharerUserID, integer),
       REQUIRED(TailscaleIPs, strings), POINTER(AllowedIPs, strings), POINTER(Tags, strings),
       POINTER(PrimaryRoutes, strings), REQUIRED(Addrs, strings), REQUIRED(CurAddr, text),
       REQUIRED(Relay, text), REQUIRED(PeerRelay, text), REQUIRED(RxBytes, integer),
       REQUIRED(TxBytes, integer), REQUIRED(Created, time_value), REQUIRED(LastWrite, time_value),
       REQUIRED(LastSeen, time_value), REQUIRED(LastHandshake, time_value),
       REQUIRED(Online, boolean), REQUIRED(ExitNode, boolean), REQUIRED(ExitNodeOption, boolean),
       REQUIRED(Active, boolean), REQUIRED(PeerAPIURL, strings), REQUIRED(TaildropTarget, integer),
       REQUIRED(NoFileSharingReason, text), EMPTY(Capabilities, strings), EMPTY(CapMap, raw_map),
       EMPTY(sshHostKeys, strings), OPTIONAL(ShareeNode, boolean), REQUIRED(InNetworkMap, boolean),
       REQUIRED(InMagicSock, boolean), REQUIRED(InEngine, boolean), OPTIONAL(Expired, boolean),
       POINTER(KeyExpiry, time_value), POINTER(Location, location));
MAP_OF(peers, peer);
SCHEMA(status, REQUIRED(Version, text), REQUIRED(TUN, boolean), REQUIRED(BackendState, text),
       OPTIONAL(HaveNodeKey, boolean), REQUIRED(AuthURL, text), REQUIRED(TailscaleIPs, strings),
       REQUIRED(Self, peer), POINTER(ExitNodeStatus, exit_node), REQUIRED(Health, strings),
       REQUIRED(MagicDNSSuffix, text), REQUIRED(CurrentTailnet, tailnet),
       REQUIRED(CertDomains, strings), REQUIRED(ExtraRecords, dns_records), REQUIRED(Peer, peers),
       REQUIRED(User, status_users), REQUIRED(ClientVersion, client_version));

SCHEMA(partial, REQUIRED(Name, text), REQUIRED(Started, time_value),
       REQUIRED(DeclaredSize, integer), REQUIRED(Received, integer), OPTIONAL(PartialPath, text),
       OPTIONAL(FinalPath, text), OPTIONAL(Done, boolean));
ARRAY_VALUES(incoming, partial);
SCHEMA(outgoing_file, OPTIONAL(ID, text), OPTIONAL(PeerID, text), OPTIONAL(Name, text),
       REQUIRED(Started, time_value), REQUIRED(DeclaredSize, integer), REQUIRED(Sent, integer),
       REQUIRED(Finished, boolean), REQUIRED(Succeeded, boolean));
LIST(outgoing, outgoing_file);
SCHEMA(share, OPTIONAL(name, text), OPTIONAL(path, text), OPTIONAL(who, text),
       OPTIONAL(bookmarkData, text));
LIST(shares, share);

SCHEMA(primary_action, REQUIRED(URL, text), REQUIRED(Label, text));
SCHEMA(warning, REQUIRED(WarnableCode, text), REQUIRED(Severity, text), REQUIRED(Title, text),
       REQUIRED(Text, text), POINTER(BrokenSince, time_value), EMPTY(Args, raw_map),
       EMPTY(DependsOn, strings), OPTIONAL(ImpactsConnectivity, boolean),
       POINTER(PrimaryAction, primary_action), OPTIONAL(ETag, text));
MAP_VALUES(warnings, warning);
SCHEMA(health, REQUIRED(Warnings, warnings));
SCHEMA(origin, OPTIONAL(Name, text), REQUIRED(Scope, text));
SCHEMA(summary, POINTER(Scope, text), POINTER(Origin, origin));
SCHEMA(setting, POINTER(Value, raw), POINTER(Error, text), POINTER(Origin, origin));
MAP_VALUES(settings, setting);
SCHEMA(policy, POINTER(Summary, summary), EMPTY(Settings, settings));

static const struct notify_field values[] = {POINTER(SelfChange, node),
                                             POINTER(InitialStatus, status),
                                             POINTER(PeerChangedPatch, patches),
                                             POINTER(PeersChanged, nodes),
                                             POINTER(PeersRemoved, ids),
                                             POINTER(UserProfiles, profiles),
                                             POINTER(UserProfile, profile),
                                             POINTER(PeerState, peer_states),
                                             POINTER(Engine, engine),
                                             POINTER(IncomingFiles, incoming),
                                             POINTER(OutgoingFiles, outgoing),
                                             POINTER(ClientVersion, client_version),
                                             POINTER(DriveShares, shares),
                                             POINTER(Health, health),
                                             POINTER(Policy, policy)};

static int token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct json_w *w = ctx;
    if (!truncated)
        json_w_token(w, t, s, n);
    return truncated || w->overflow;
}

static void write_raw(struct json_w *w, const char *s, size_t n)
{
    struct json_parser p;
    char scratch[LOCALAPI_NOTIFY_TOKEN_MAX];
    json_init(&p, scratch, sizeof scratch, token, w);
    if (json_feed(&p, (const uint8_t *)s, n) < 0 || json_feed(&p, NULL, 0) != JSON_DONE)
        w->overflow = 1;
}

static int omit_field(const struct notify_field *f, const char *s, size_t n)
{
    if (f->omit == KEEP)
        return 0;
    if (!s || json_value_is_null(s, n))
        return 1;
    if (f->omit == OMIT_NIL)
        return 0;
    if (f->omit == OMIT_EMPTY) {
        size_t cursor = 0, len;
        return !json_value_item(s, n, &cursor, &len);
    }
    return IS_LIT(s, n, "false") || IS_LIT(s, n, "0") || IS_LIT(s, n, "-0") ||
        IS_LIT(s, n, "\"\"") || (f->type->kind == TIME && IS_LIT(s, n, "\"0001-01-01T00:00:00Z\""));
}

static void write_typed(struct json_w *w, const struct notify_type *type, const char *s, size_t n,
                        uint64_t mask);

static void warning_text(struct json_w *w, const char *body, size_t size, const char *action,
                         size_t action_size)
{
    char text_buf[LOCALAPI_NOTIFY_TOKEN_MAX], label[LOCALAPI_NOTIFY_TOKEN_MAX],
        url[LOCALAPI_NOTIFY_TOKEN_MAX];
    size_t len;
    const char *v = json_value_member(body, size, "Text", &len);
    (void)json_value_string(v, v ? len : 0, text_buf, sizeof text_buf);
    v = json_value_member(action, action_size, "Label", &len);
    (void)json_value_string(v, v ? len : 0, label, sizeof label);
    v = json_value_member(action, action_size, "URL", &len);
    (void)json_value_string(v, v ? len : 0, url, sizeof url);
    char joined[3 * LOCALAPI_NOTIFY_TOKEN_MAX + 2];
    fmt(joined, sizeof joined, "%s %s: %s", text_buf, label, url);
    json_key_str(w, "Text", joined);
}

static void write_object(struct json_w *w, const struct notify_type *type, const char *s, size_t n,
                         uint64_t mask)
{
    size_t action_len = 0;
    const char *action = type == &warning && !(mask & IPN_NOTIFY_HEALTH_ACTIONS)
        ? json_value_member(s, n, "PrimaryAction", &action_len)
        : NULL;
    if (action && *action != '{')
        action = NULL;
    json_obj(w);
    for (const struct notify_field *f = type->fields; f->name && !w->overflow; f++) {
        if (action && f->type == &primary_action)
            continue;
        if (action && !strcmp(f->name, "Text")) {
            warning_text(w, s, n, action, action_len);
            continue;
        }
        size_t len = 0;
        const char *v = json_value_member(s, n, f->name, &len);
        if (!omit_field(f, v, len)) {
            json_key(w, f->name);
            write_typed(w, f->type, v, len, mask);
        }
    }
    json_obj_end(w);
}

static void write_item(struct json_w *w, const struct notify_type *type, const char *s, size_t len,
                       uint64_t mask)
{
    if ((type->kind == VALUE_ARRAY || type->kind == VALUE_MAP) && json_value_is_null(s, len))
        write_object(w, type->item, "", 0, mask);
    else
        write_typed(w, type->item, s, len, mask);
}

static void write_container(struct json_w *w, const struct notify_type *type, const char *s,
                            size_t n, uint64_t mask)
{
    size_t len;
    const char *v;
    if (type->kind == MAP || type->kind == VALUE_MAP) {
        char key[JSON_KEY_MAX];
        const char *after = NULL;
        json_obj(w);
        while (!w->overflow && (v = json_value_next_key(s, n, after, key, sizeof key, &len))) {
            json_key(w, key);
            write_item(w, type, v, len, mask);
            after = key;
        }
        json_obj_end(w);
        return;
    }
    size_t cursor = 0;
    json_arr(w);
    while (!w->overflow && (v = json_value_item(s, n, &cursor, &len)))
        write_item(w, type, v, len, mask);
    json_arr_end(w);
}

static void write_zero(struct json_w *w, const struct notify_type *type)
{
    switch (type->kind) {
    case TEXT:
        json_str(w, "", 0);
        break;
    case WG_STATE:
        json_str(w, LIT("none"));
        break;
    case INTEGER:
        json_i64(w, 0);
        break;
    case BOOL:
        json_bool(w, 0);
        break;
    case NODE_KEY: {
        const struct node_public zero = {0};
        char key[KEY_NODE_TEXT_MAX];
        key_node_text(key, &zero);
        json_str(w, key, strlen(key));
        break;
    }
    case TIME:
        json_str(w, LIT("0001-01-01T00:00:00Z"));
        break;
    default:
        json_null(w);
        break;
    }
}

static void write_typed(struct json_w *w, const struct notify_type *type, const char *s, size_t n,
                        uint64_t mask)
{
    if (!s || json_value_is_null(s, n)) {
        write_zero(w, type);
        return;
    }
    int64_t number;
    switch (type->kind) {
    case OBJECT:
        if (*s == '{')
            write_object(w, type, s, n, mask);
        else
            w->overflow = 1;
        break;
    case MAP:
    case ARRAY:
    case VALUE_MAP:
    case VALUE_ARRAY:
        if (*s == (type->kind == MAP || type->kind == VALUE_MAP ? '{' : '['))
            write_container(w, type, s, n, mask);
        else
            w->overflow = 1;
        break;
    case INTEGER:
        if (json_parse_i64(s, n, &number))
            w->overflow = 1;
        else
            json_i64(w, number);
        break;
    case BOOL:
        if (*s != 't' && *s != 'f')
            w->overflow = 1;
        else
            json_bool(w, *s == 't');
        break;
    case TIME: {
        char date[48];
        struct gotime t;
        if (json_value_string(s, n, date, sizeof date) || gotime_parse(&t, date, strlen(date)))
            w->overflow = 1;
        else
            json_str(w, date, gotime_format(date, sizeof date, &t));
        break;
    }
    case NODE_KEY: {
        char key[KEY_NODE_TEXT_MAX];
        struct node_public parsed;
        if (json_value_string(s, n, key, sizeof key) || key_node_parse(&parsed, key))
            w->overflow = 1;
        else {
            key_node_text(key, &parsed);
            json_str(w, key, strlen(key));
        }
        break;
    }
    case WG_STATE: {
        char state[sizeof "established"];
        if (json_value_string(s, n, state, sizeof state) ||
            (strcmp(state, "none") != 0 && strcmp(state, "handshake") != 0 &&
             strcmp(state, "established") != 0 && strcmp(state, "expired") != 0))
            w->overflow = 1;
        else
            json_str(w, state, strlen(state));
        break;
    }
    case TEXT:
        if (*s != '"') {
            w->overflow = 1;
            break;
        }
        /* fall through */
    case RAW:
        write_raw(w, s, n);
        break;
    }
}

void localapi_debug_notify_value(struct json_w *w, const char *member, const char *json, size_t len,
                                 uint64_t mask)
{
    for (size_t i = 0; i < sizeof values / sizeof values[0]; i++) {
        if (!strcmp(values[i].name, member)) {
            write_typed(w, values[i].type, json, len, mask);
            return;
        }
    }
    write_raw(w, json, len);
}
