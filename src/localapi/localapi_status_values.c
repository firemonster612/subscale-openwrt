/* The values of ipnstate.Status that LocalAPI's status stream writes: the
 * members before Peer, each PeerStatus and each UserProfile, from ipn and the
 * netmap. Engine fields (traffic, endpoints, handshakes) stay zero until the
 * engine exists.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/key.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/version.h"
#include "engine/engine.h"
#include "ipn/ipn.h"
#include "ipn/ipn_health_watch.h"
#include "ipn/ipn_state.h"
#include "localapi/localapi_internal.h"
#include "magic/magicsock.h"
#include "netmap/exit_node.h"
#include "netmap/netmap.h"
#include "netmap/netmap_json.h"
#include "netmap/netmap_key.h"
#include "netmap/netmap_metadata.h"
#include "peerapi/peerapi.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include "tailcfg/tailcfg.h"
#include "taildrop/taildrop.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

static const struct gotime zero_time; /* Go's zero time.Time */

/* A loop_now instant as Go's local wall time, or the zero time for none. */
static void json_loop_time(struct json_w *w, const char *key, uint64_t when)
{
    if (!when) {
        netmap_json_time(w, key, &zero_time);
        return;
    }
    struct timespec t = loop_wall_at(when);
    char stamp[48];
    size_t n = fmt_time_local(stamp, sizeof stamp, t.tv_sec, (uint32_t)t.tv_nsec);
    json_key(w, key);
    json_str(w, stamp, n);
}

/* The addresses of a node that are single IPs, or null when there are none. */
static void tailscale_ips(struct json_w *w, const struct netmap *m, const struct nm_node *n)
{
    int any = 0;
    for (const struct nm_prefix *p = netmap_first(m, n->addresses); p; p = netmap_next(m, p)) {
        char ip[64];
        if (!prefix_is_single(&p->prefix))
            continue;
        if (!any++)
            json_arr(w);
        struct netaddr a = {p->prefix.family, {0}, 0};
        memcpy(a.ip, p->prefix.ip, sizeof a.ip);
        netaddr_format(&a, ip, sizeof ip);
        json_str(w, ip, strlen(ip));
    }
    if (any)
        json_arr_end(w);
    else
        json_null(w);
}

static const char *derp_region_code(const struct netmap *m, int64_t region)
{
    const struct nm_region *r = netmap_region(m, region);
    return r ? netmap_string(m, r->code) : "";
}

static void peer_location_caps(struct json_w *w, const struct netmap *m, const struct nm_node *n,
                               int self)
{
    if (self)
        netmap_json_caps_deprecated(w, m, n);
    else if (n) {
        size_t len;
        const char *caps = netmap_metadata(m, n, NM_META_CAPABILITIES, &len);
        if (caps && *caps == '[' && len > 2) {
            json_key(w, "Capabilities");
            json_raw(w, caps, len);
        }
    }
    if (n && n->capmap.len) {
        json_key(w, "CapMap");
        json_raw(w, netmap_string(m, n->capmap), n->capmap.len);
    }
    size_t loc_len = 0;
    const char *location = n ? exit_node_location(m, n, &loc_len) : NULL;
    if (location && *location == '{') {
        json_key(w, "Location");
        json_raw(w, location, loc_len);
    }
}

static void status_endpoints(struct json_w *w, int self)
{
    if (self) {
        json_arr(w);
        size_t count;
        const struct tailcfg_endpoint *eps = magic_endpoints(&count);
        for (size_t i = 0; i < count; i++) {
            char addr[NETADDR_PORT_TEXT_MAX];
            netaddr_format_port(&eps[i].addr, addr, sizeof addr);
            json_str(w, addr, strlen(addr));
        }
        json_arr_end(w);
    } else
        json_null(w);
}

/* CurAddr, Relay (the home DERP) and PeerRelay, as populatePeerStatus fills them. */
static void peer_paths(struct json_w *w, const struct netmap *m, const struct nm_node *n, int self)
{
    char cur[MAGIC_ADDR_TEXT] = "", relay[MAGIC_ADDR_TEXT] = "";
    if (n && !self)
        magic_peer_path(netmap_node_key(n), cur, relay);
    json_key_str(w, "CurAddr", cur);
    json_key_str(w, "Relay",
                 n ? derp_region_code(m, self ? magic_preferred_derp() : n->home_derp) : "");
    json_key_str(w, "PeerRelay", relay);
}
static void status_peer_urls(struct json_w *w, const struct netmap *m, const struct nm_node *n)
{
    static const int families[] = {AF_INET, AF_INET6};
    int count = 0;
    for (size_t i = 0; n && i < sizeof families / sizeof families[0]; i++) {
        struct netaddr address;
        if (!netmap_peerapi_family(m, n, families[i], &address))
            continue;
        if (!count++)
            json_arr(w);
        char addr[NETADDR_PORT_TEXT_MAX], url[64];
        netaddr_format_port(&address, addr, sizeof addr);
        fmt(url, sizeof url, "http://%s", addr);
        json_str(w, url, strlen(url));
    }
    if (count)
        json_arr_end(w);
    else
        json_null(w);
}

static void status_times(struct json_w *w, const struct netmap *m, const struct nm_node *n,
                         const struct node_public *pub, uint64_t handshake)
{
    size_t created_len = 0;
    const char *created = n ? netmap_metadata(m, n, NM_META_CREATED, &created_len) : NULL;
    if (created) {
        json_key(w, "Created");
        json_raw(w, created, created_len);
    } else
        netmap_json_time(w, "Created", &zero_time);
    json_loop_time(w, "LastWrite", pub ? magic_peer_last_write(pub) : 0);
    netmap_json_time(w, "LastSeen", n && pub && n->last_seen.present ? &n->last_seen : &zero_time);
    json_loop_time(w, "LastHandshake", handshake);
}
void localapi_status_peer(struct json_w *w, const struct netmap *m, const struct nm_node *n,
                          int self, const uint8_t *peer_key)
{
    const struct nm_hostinfo *hi = n ? netmap_at(m, n->hostinfo) : NULL;
    char key[73];
    const uint8_t *public_key = n ? netmap_node_key(n)->b : peer_key;
    fmt_key(key, "nodekey:", public_key ? public_key : (const uint8_t[32]){0});
    json_obj(w);
    json_key_str(w, "ID", n ? netmap_string(m, n->stable_id) : "");
    json_key_i64(w, "NodeID", n ? n->id : 0);
    json_key_str(w, "PublicKey", key);
    /* Without hostinfo, the self entry reports the local OS, and the local hostname too when
     * it has no netmap node. */
    const char *hostname = "";
    const char *os = "";
    if (hi) {
        hostname = netmap_string(m, hi->hostname);
        os = netmap_string(m, hi->os);
    } else if (self) {
        hostname = n ? "" : ipn_hostname();
        os = "linux";
    }
    json_key_str(w, "HostName", hostname);
    json_key_str(w, "DNSName", n ? netmap_string(m, n->name) : "");
    json_key_str(w, "OS", os);
    json_key_i64(w, "UserID", n ? n->user : 0);
    if (n && n->sharer)
        json_key_i64(w, "AltSharerUserID", n->sharer);
    json_key(w, "TailscaleIPs");
    if (n)
        tailscale_ips(w, m, n);
    else
        json_null(w);
    if (n) {
        if (n->allowed_ips.first.off) {
            json_key(w, "AllowedIPs");
            netmap_json_prefixes(w, m, n->allowed_ips, NETMAP_PREFIX_BITS);
        }
        if (n->tags.first.off) {
            json_key(w, "Tags");
            netmap_json_texts(w, m, n->tags);
        }
        if (n->primary_routes.first.off) {
            json_key(w, "PrimaryRoutes");
            netmap_json_prefixes(w, m, n->primary_routes, NETMAP_PREFIX_BITS);
        }
    }
    json_key(w, "Addrs");
    status_endpoints(w, self);
    peer_paths(w, m, n, self);
    /* The self entry has no WireGuard peer; others report wireguard-go's counters and
     * magicsock's last send, as wgengine and magicsock UpdateStatus fill them. */
    const struct node_public *pub = self ? NULL : KEY_AT(struct node_public, public_key);
    struct engine_peer_io io = pub ? engine_peer_io(pub) : (struct engine_peer_io){0};
    json_key_i64(w, "RxBytes", (int64_t)io.rx);
    json_key_i64(w, "TxBytes", (int64_t)io.tx);
    status_times(w, m, n, pub, io.handshake);
    /* Self is online as health.Tracker.GetInPollNetMap says: never without the tracker. */
    json_key_bool(w, "Online",
                  self ? UTS_HAS_HEALTH && ipn_in_map_poll() : n && n->online == NETMAP_ONLINE);
    const char *exit_id = ipn_current_prefs()->exit_node_id;
    json_key_bool(w, "ExitNode",
                  n && !self && *exit_id && !strcmp(exit_id, netmap_string(m, n->stable_id)));
    json_key_bool(w, "ExitNodeOption", n && exit_node_offered(m, n));
    json_key_bool(w, "Active", n && !self && magic_peer_active(netmap_node_key(n)));
    json_key(w, "PeerAPIURL");
    if (self)
        peerapi_urls(w);
    else
        status_peer_urls(w, m, n);
    json_key(w, "TaildropTarget");
    /* Without taildrop, TaildropTargetUnknown: only the taildrop extension sets it. */
    int64_t taildrop_target = TAILDROP_TARGET_UNKNOWN;
    if (UTS_HAS_TAILDROP && !self && n)
        taildrop_target = ipn_state() != IPN_RUNNING ? TAILDROP_TARGET_IPN_NOT_RUNNING
                                                     : taildrop_target_status(m, n);
    json_i64(w, taildrop_target);
    json_key_str(w, "NoFileSharingReason", "");
    if (!self && hi && hi->ssh_hostkeys.first.off) {
        json_key(w, "sshHostKeys");
        netmap_json_texts(w, m, hi->ssh_hostkeys);
    }
    peer_location_caps(w, m, n, self);
    json_key_bool(w, "InNetworkMap", n != NULL);
    json_key_bool(w, "InMagicSock",
                  n && !self &&
                      (n->wireguard_only || !key_disco_is_zero(netmap_node_disco_key(n))));
    /* wgengine adds every peer wireguard-go holds; a stopped engine keeps the retained ones. */
    json_key_bool(w, "InEngine", io.in_engine || (!n && peer_key));
    if (n && n->expired)
        json_key_bool(w, "Expired", 1);
    if (n && n->key_expiry.present && n->key_expiry.sec)
        netmap_json_time(w, "KeyExpiry", &n->key_expiry);
    json_obj_end(w);
}

/* NetworkMap.AnyPeersAdvertiseRoutes: a primary route other than a peer's own
 * Tailscale address. */
static int peers_advertise_routes(const struct netmap *m)
{
    for (const struct nm_node *n = netmap_first(m, netmap_state(m)->peers); n;
         n = netmap_next(m, n))
        for (const struct nm_prefix *r = netmap_first(m, n->primary_routes); r;
             r = netmap_next(m, r)) {
            struct netaddr ip = prefix_addr(&r->prefix);
            if (!netaddr_is_tailscale(&ip) || !prefix_is_single(&r->prefix))
                return 1;
        }
    return 0;
}

/* ExitNodeStatus, when the chosen exit node is in the netmap. */
static void exit_node_status(struct json_w *w, const struct netmap *m)
{
    const char *id = ipn_current_prefs()->exit_node_id;
    const struct nm_node *n = netmap_first(m, netmap_state(m)->peers);
    while (n && (!*id || strcmp(id, netmap_string(m, n->stable_id)) != 0))
        n = netmap_next(m, n);
    if (!n)
        return;
    json_key(w, "ExitNodeStatus");
    json_obj(w);
    json_key_str(w, "ID", id);
    json_key_bool(w, "Online", n->online == NETMAP_ONLINE);
    if (n->addresses.first.off) {
        json_key(w, "TailscaleIPs");
        netmap_json_prefixes(w, m, n->addresses, NETMAP_PREFIX_BITS);
    }
    json_obj_end(w);
}

void localapi_status_head(struct json_w *w)
{
    const struct netmap *m = ipn_netmap();
    const struct nm_state *s = m ? netmap_state(m) : NULL;
    const struct nm_node *self = m ? netmap_at(m, s->self) : NULL;
    const struct nm_dns *dns = m ? netmap_at(m, s->dns) : NULL;
    char suffix[256] = "";
    netmap_magic_dns_suffix(m, suffix, sizeof suffix);
    json_obj(w);
    json_key_str(w, "Version", TS_VERSION_LONG);
    json_key_bool(w, "TUN", ipn_tun());
    json_key_str(w, "BackendState", ipn_state_name(ipn_state()));
    if (ipn_have_node_key())
        json_key_bool(w, "HaveNodeKey", 1);
    json_key_str(w, "AuthURL", ipn_auth_url());
    json_key(w, "TailscaleIPs");
    if (self)
        tailscale_ips(w, m, self);
    else
        json_null(w);
    json_key(w, "Self");
    localapi_status_peer(w, m, self, 1, NULL);
    if (m)
        exit_node_status(w, m);
    /* Tracker.Strings is nil without the health feature, and the hints append to it. */
    int routes_hint = m && !ipn_current_prefs()->route_all && peers_advertise_routes(m);
    json_key(w, "Health");
    if (!UTS_HAS_HEALTH && !routes_hint) {
        json_null(w);
    } else {
        json_arr(w);
        ipn_health_status_json(w, m);
        if (routes_hint)
            json_str(w, IPN_WARN_ACCEPT_ROUTES_OFF, sizeof IPN_WARN_ACCEPT_ROUTES_OFF - 1);
        json_arr_end(w);
    }
    json_key_str(w, "MagicDNSSuffix", suffix);
    json_key(w, "CurrentTailnet");
    if (m) {
        json_obj(w);
        json_key_str(w, "Name", netmap_string(m, s->domain));
        size_t len;
        const char *stable =
            self ? netmap_metadata(m, self, NM_META_STABLE_TAILNET_ID, &len) : NULL;
        json_key(w, "StableID");
        if (stable)
            json_raw(w, stable, len);
        else
            json_str(w, "", 0);
        json_key_str(w, "MagicDNSSuffix", suffix);
        json_key_bool(w, "MagicDNSEnabled", dns && dns->proxied);
        json_obj_end(w);
    } else
        json_null(w);
    json_key(w, "CertDomains");
    if (dns && dns->cert_domains.first.off)
        netmap_json_texts(w, m, dns->cert_domains);
    else
        json_null(w);
    json_key(w, "ExtraRecords");
    if (dns && dns->extra_records.first.off) {
        json_arr(w);
        for (const struct nm_record *r = netmap_first(m, dns->extra_records); r;
             r = netmap_next(m, r)) {
            const char *type = netmap_string(m, r->type);
            json_obj(w);
            json_key_str(w, "Name", netmap_string(m, r->name));
            if (*type)
                json_key_str(w, "Type", type);
            json_key_str(w, "Value", netmap_string(m, r->value));
            json_obj_end(w);
        }
        json_arr_end(w);
    } else
        json_null(w);
    json_obj_end(w);
}
