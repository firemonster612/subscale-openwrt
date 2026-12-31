/* Hostinfo as the backend tells control: built from prefs, the services and the engine's
 * NetInfo (applyPrefsToHostinfo), and kept as last built with the OS hostname. */
#define _GNU_SOURCE
#include "base/feature.h"
#include "base/flag_env.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "base/version.h"
#include "control/control.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "logtail/logtail.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include "tailcfg/tailcfg.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/utsname.h>

/* Hostinfo as last built, from the OS hostname and the engine's last NetInfo. */
static struct {
    char hostname[65], hostinfo[CONTROL_HOSTINFO_MAX], netinfo[TAILCFG_NETINFO_JSON_MAX];
} ipn_host;

/* netipx.ComparePrefix: family, prefix length, then address. */
static int prefix_before(const struct netprefix *a, const struct netprefix *b)
{
    if (a->family != b->family)
        return a->family == AF_INET;
    if (a->bits != b->bits)
        return a->bits < b->bits;
    return memcmp(a->ip, b->ip, sizeof a->ip) < 0;
}

struct netprefix *ipn_routes_parse(const struct ipn_prefs *p, size_t *count)
{
    static struct netprefix ipn_routes_parsed[IPN_MAX_ROUTES];
    size_t n = 0, cursor = 0;
    while (n < IPN_MAX_ROUTES && ipn_prefs_next_route(p, &cursor, &ipn_routes_parsed[n]))
        n++;
    *count = n;
    return ipn_routes_parsed;
}

/* Sorted without duplicates, in place: the sorted run never passes the next route read. */
static void hostinfo_routes(struct json_w *w, const struct ipn_prefs *prefs)
{
    size_t n, count = 0;
    struct netprefix *routes = ipn_routes_parse(prefs, &n);
    for (size_t j = 0; j < n; j++) {
        struct netprefix p = routes[j];
        size_t i = 0;
        while (i < count && prefix_before(&routes[i], &p))
            i++;
        if (i < count && prefix_equal(&routes[i], &p))
            continue;
        memmove(routes + i + 1, routes + i, (count - i) * sizeof *routes);
        routes[i] = p;
        count++;
    }
    if (!count)
        return;
    json_key(w, "RoutableIPs");
    json_arr(w);
    for (size_t i = 0; i < count; i++) {
        char text[52];
        (void)prefix_format(&routes[i], text, sizeof text);
        json_str(w, text, strlen(text));
    }
    json_arr_end(w);
}

struct hostinfo_tag {
    uint8_t offset, len;
};

static int tag_compare(const char *decoded, struct hostinfo_tag a, struct hostinfo_tag b)
{
    int order = memcmp(decoded + a.offset, decoded + b.offset, a.len < b.len ? a.len : b.len);
    return order ? order : a.len - b.len;
}

static void hostinfo_tags(struct json_w *w, const struct ipn_prefs *p)
{
    char decoded[IPN_TAGS_JSON];
    struct hostinfo_tag tags[sizeof decoded / 3];
    size_t used = 0, count = 0, cursor = 0;
    int size;
    while (count < sizeof tags / sizeof *tags &&
           (size = ipn_prefs_next_string(p, IPF_ADVERTISE_TAGS, &cursor, decoded + used,
                                         sizeof decoded - used)) >= 0) {
        struct hostinfo_tag tag = {(uint8_t)used, (uint8_t)size};
        size_t i = 0;
        while (i < count && tag_compare(decoded, tags[i], tag) < 0)
            i++;
        if (i < count && tag_compare(decoded, tags[i], tag) == 0)
            continue;
        memmove(tags + i + 1, tags + i, (count - i) * sizeof *tags);
        tags[i] = tag;
        count++;
        used += (size_t)size + 1;
    }
    if (!count)
        return;
    json_key(w, "RequestTags");
    json_arr(w);
    for (size_t i = 0; i < count; i++)
        json_str(w, decoded + tags[i].offset, tags[i].len);
    json_arr_end(w);
}

/* tailcfg.Hostinfo as JSON from prefs p, reduced to what we know; "" when it does not fit. */
static void build(const struct ipn_prefs *p)
{
    struct utsname u;
    struct json_w w;
    if (uname(&u))
        u.release[0] = 0;
    json_w_init(&w, ipn_host.hostinfo, sizeof ipn_host.hostinfo - 1);
    json_obj(&w);
    json_key_str(&w, "IPNVersion", TS_VERSION_LONG);
    json_key_str(&w, "BackendLogID", logtail_public_id());
    json_key_str(&w, "OS", "linux");
    json_key_str(&w, "OSVersion", u.release);
    json_key_bool(&w, "Userspace", !ipn_tun());
    json_key_bool(&w, "UserspaceRouter", !ipn_tun());
    json_key_str(&w, "Hostname", p->hostname[0] ? p->hostname : ipn_host.hostname);
    if (p->shields_up)
        json_key_bool(&w, "ShieldsUp", 1);
    if (flag_env_no_logs_no_support())
        json_key_bool(&w, "NoLogsNoSupport", 1);
    if (UTS_HAS_APPCONNECTORS)
        json_key_bool(&w, "AppConnector", p->app_connector.advertise);
    if (UTS_HAS_REMOTECONFIG && p->remote_config)
        json_key_bool(&w, "RemoteConfig", 1);
    hostinfo_tags(&w, p);
    hostinfo_routes(&w, p);
    if (ipn_host.netinfo[0]) {
        json_key(&w, "NetInfo");
        json_raw(&w, ipn_host.netinfo, strlen(ipn_host.netinfo));
    }
    for (const struct ipn_service *s = ipn_services(); s->reconfig; s++)
        if (s->hostinfo)
            s->hostinfo(&w, p);
    /* An unresolved automatic choice is not reported until it resolves. */
    if (p->exit_node_id[0] && strcmp(p->exit_node_id, IPN_EXIT_AUTO_ANY) != 0)
        json_key_str(&w, "ExitNodeID", p->exit_node_id);
    json_obj_end(&w);
    ipn_host.hostinfo[w.overflow ? 0 : w.len] = 0;
}

void ipn_hostinfo_reset(void)
{
    struct utsname u;
    ipn_host.hostname[0] = ipn_host.hostinfo[0] = ipn_host.netinfo[0] = 0;
    if (uname(&u) == 0)
        fmt_copy(ipn_host.hostname, sizeof ipn_host.hostname, u.nodename);
}
void ipn_hostinfo_set_netinfo(const char *json)
{
    fmt_copy(ipn_host.netinfo, sizeof ipn_host.netinfo, json);
}
const char *ipn_hostname(void)
{
    return ipn_host.hostname;
}
const char *ipn_hostinfo_json(void)
{
    return ipn_host.hostinfo;
}
const char *ipn_netinfo_json(void)
{
    return ipn_host.netinfo;
}
void ipn_hostinfo_changed(void)
{
    build(ipn_current_prefs());
    if (ipn_control_running())
        control_set_hostinfo(ipn_host.hostinfo);
}
