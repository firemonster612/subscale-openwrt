/* Control's side of tailnet lock's backend for the ipn_tka units, which link the backend
 * without LTO and --wrap control's peer filter, refilter and RPCs (IPN_TKA_WRAP in mk/unit.mk). One
 * RPC is pending at a time; answer() and the answer_* replies below answer it, and
 * publish_map() makes a netmap the current one, as control does, and syncs. Include once
 * per unit. */
#ifndef SUBSCALE_TEST_IPN_TKA_FAKE_H
#define SUBSCALE_TEST_IPN_TKA_FAKE_H
#include "../netmap/netmap_fixture.h"
#include "../support/wrap.h"
#include "../tka/tka_fixture.h"
#include "base/base64.h"
#include "base/fmt.h"
#include "control/control.h"
#include "ipn/ipn.h"
#include "ipn/ipn_health_watch.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_tka_internal.h"
#include "netmap/netmap.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static netmap_filter_fn *installed;
static control_rpc_cb *pending;
static char *reply_buf, pending_path[64];
static size_t reply_cap;
static uint8_t fake_arena[65536];
static struct netmap fake_map;

void __wrap_control_set_peer_filter(netmap_filter_fn *f)
{
    installed = f;
}
WRAP_STUB(control_set_peer_filter);
void __wrap_ipn_reconfig(void)
{
}
WRAP_STUB(ipn_reconfig);
void __wrap_control_refilter(void)
{
    if (ipn_netmap() == &fake_map)
        netmap_refilter(&fake_map);
}
WRAP_STUB(control_refilter);
int __wrap_control_noise_post(const struct control_rpc *req, control_rpc_cb *cb, void *ctx)
{
    (void)ctx;
    CHECK(!pending);
    pending = cb;
    reply_buf = req->reply;
    reply_cap = req->reply_cap;
    fmt(pending_path, sizeof pending_path, "%s", req->path);
    return 0;
}
WRAP_STUB(control_noise_post);

/* Answers the pending RPC to path with a 200 and n bytes of body (n == reply_cap: too big). */
static inline void answer_n(const char *path, const char *body, size_t n)
{
    control_rpc_cb *cb = pending;
    CHECK(cb && !strcmp(pending_path, path) && n <= reply_cap);
    pending = NULL;
    memcpy(reply_buf, body, n < reply_cap ? n : 0);
    cb(NULL, 200, reply_buf, n);
}
static inline void answer(const char *path, const char *body)
{
    answer_n(path, body, strlen(body));
}

/* Control's replies: a bootstrap with genesis; a sync offer at head over ancestor (NULL:
 * none) with the n AUMs we miss; an offer or send at head alone. */
static char fake_reply[32 * 1024];
static inline size_t put_aums(size_t at, const struct tka_fixture_aum *aums, unsigned n)
{
    for (unsigned i = 0; i < n; i++) {
        at += fmt(fake_reply + at, sizeof fake_reply - at, "%s\"", i ? "," : "");
        CHECK(at + aums[i].n * 4 / 3 + 8 < sizeof fake_reply);
        base64_encode(fake_reply + at, aums[i].b, aums[i].n);
        at += strlen(fake_reply + at);
        at += fmt(fake_reply + at, sizeof fake_reply - at, "\"");
    }
    return at;
}
static inline void answer_bootstrap(const struct tka_fixture_aum *genesis)
{
    size_t n = fmt(fake_reply, sizeof fake_reply, "{\"GenesisAUM\":");
    n = put_aums(n, genesis, 1);
    n += fmt(fake_reply + n, sizeof fake_reply - n, "}");
    answer_n("/machine/tka/bootstrap", fake_reply, n);
}
static inline void answer_offer(const char *head, const char *ancestor,
                                const struct tka_fixture_aum *aums, unsigned n)
{
    size_t len = fmt(fake_reply, sizeof fake_reply, "{\"Head\":\"%s\"", head);
    if (ancestor)
        len += fmt(fake_reply + len, sizeof fake_reply - len, ",\"Ancestors\":[\"%s\"]", ancestor);
    if (n) {
        len += fmt(fake_reply + len, sizeof fake_reply - len, ",\"MissingAUMs\":[");
        len = put_aums(len, aums, n);
        len += fmt(fake_reply + len, sizeof fake_reply - len, "]");
    }
    len += fmt(fake_reply + len, sizeof fake_reply - len, "}");
    answer_n("/machine/tka/sync/offer", fake_reply, len);
}
static inline void answer_head(const char *path, const char *head)
{
    answer_n(path, fake_reply, fmt(fake_reply, sizeof fake_reply, "{\"Head\":\"%s\"}", head));
}

/* What a tailnet lock change answered, recorded by tka_answer_done. */
struct tka_answer {
    int calls;
    enum ipn_tka_result result;
    char text[256];
};
static inline void tka_answer_done(void *ctx, enum ipn_tka_result result, const char *text,
                                   size_t n)
{
    struct tka_answer *a = ctx;
    a->calls++;
    a->result = result;
    fmt(a->text, sizeof a->text, "%.*s", (int)n, text);
}

/* The peers the current fake netmap publishes. */
static inline unsigned peers_kept(void)
{
    unsigned kept = 0;
    for (const struct nm_node *p = netmap_first(&fake_map, netmap_state(&fake_map)->peers); p;
         p = netmap_next(&fake_map, p))
        kept++;
    return kept;
}

static inline void publish_map(const char *response, size_t n)
{
    netmap_init(&fake_map, fake_arena, sizeof fake_arena);
    netmap_set_filter(&fake_map, installed);
    netmap_apply(&fake_map, response, n);
    ipn_adopt_netmap(&fake_map);
    ipn_tka_netmap(&fake_map);
}

/* Peers kept once the filter runs again, as control_refilter does. */
static inline unsigned refiltered(void)
{
    netmap_refilter(&fake_map);
    return peers_kept();
}
/* Whether a tailnet lock health message contains text. */
static inline int health_has(const char *text)
{
    static char lines[4096];
    (void)ipn_health_lines(lines, sizeof lines);
    return strstr(lines, text) != NULL;
}

/* Publishes a netmap with peers 2 to npeers + 1 on a tailnet locked at head; returns the
 * peers kept. */
static inline unsigned publish_peers(const char *head, unsigned npeers)
{
    char response[512];
    size_t n =
        fmt(response, sizeof response,
            "{\"Node\":{\"ID\":1,\"CapMap\":{\"https://tailscale.com/cap/tailnet-lock\":[]}},"
            "\"Peers\":[");
    for (unsigned i = 0; i < npeers; i++)
        n += fmt(response + n, sizeof response - n, "%s{\"ID\":%u}", i ? "," : "", i + 2);
    n += fmt(response + n, sizeof response - n, "],\"TKAInfo\":{\"Head\":\"%s\"}}", head);
    publish_map(response, n);
    return peers_kept();
}
#endif
