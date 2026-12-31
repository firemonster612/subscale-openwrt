/* Tailnet lock's control RPCs over ts2021 (/machine/tka/...): the lease on the helper, its
 * request and reply buffers, one exchange at a time, and AUMs as JSON fields ([]byte in
 * base64, as Go encodes it). The lease is the one rule for who talks to control: the sync
 * holds it for a whole sync and a LocalAPI write or read from when it starts until it ends.
 * A write waits for the sync or a read, the sync waits for a write or a read, waiters are
 * served in the order they claimed, and a second write (or read) while one holds or waits
 * fails at once. A release wipes what the holder's requests and replies wrote (init's support
 * disablement secret among them).
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "control/control.h"
#include "crypto/crypto.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_tka_internal.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "tailcfg/tailcfg.h"
#include "tka/tka.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* The exchanges' bodies, each one or two full-size AUMs in base64 or many small ones, and
 * the lease holder's scratch. */
static struct {
    char request[IPN_TKA_REQUEST_KIB * 1024], reply[IPN_TKA_REPLY_KIB * 1024];
    uint8_t scratch[TKA_AUM_MAX];
} ipn_tka_rpc_buf;
static struct {
    struct json_w w;
    uint8_t busy;                    /* an exchange is in flight */
    size_t request_used, reply_used; /* bytes the holder's earlier exchanges wrote */
    ipn_tka_rpc_reply *reply;
    ipn_tka_rpc_error *error;
} ipn_tka_rpc;
/* holder is the owner plus one, 0 for none; queue holds owners in the order they claimed. */
static struct {
    uint8_t holder, nqueue, granting;
    uint8_t queue[IPN_TKA_OWNERS];
    ipn_tka_granted *granted[IPN_TKA_OWNERS];
} ipn_tka_lease;

static int queued(enum ipn_tka_owner who)
{
    return memchr(ipn_tka_lease.queue, who, ipn_tka_lease.nqueue) != NULL;
}

/* Hands the free helper to the waiters in order; each may release it again at once. */
static void grant(void)
{
    if (ipn_tka_lease.granting)
        return;
    ipn_tka_lease.granting = 1;
    while (!ipn_tka_lease.holder && ipn_tka_lease.nqueue) {
        enum ipn_tka_owner who = ipn_tka_lease.queue[0];
        memmove(ipn_tka_lease.queue, ipn_tka_lease.queue + 1, --ipn_tka_lease.nqueue);
        ipn_tka_lease.holder = (uint8_t)(who + 1);
        ipn_tka_lease.granted[who](who);
    }
    ipn_tka_lease.granting = 0;
}

enum ipn_tka_claim ipn_tka_rpc_claim(enum ipn_tka_owner who, ipn_tka_granted *granted)
{
    if (ipn_tka_lease.holder == who + 1 || queued(who))
        return IPN_TKA_REFUSED;
    if (!ipn_tka_lease.holder && !ipn_tka_lease.nqueue) {
        ipn_tka_lease.holder = (uint8_t)(who + 1);
        return IPN_TKA_HELD;
    }
    ipn_tka_lease.granted[who] = granted;
    ipn_tka_lease.queue[ipn_tka_lease.nqueue++] = (uint8_t)who;
    return IPN_TKA_QUEUED;
}

static size_t max_size(size_t a, size_t b)
{
    return a > b ? a : b;
}

/* Only the bytes written are wiped, so untouched pages stay out of RSS. */
static void wipe(void)
{
    crypto_wipe(ipn_tka_rpc_buf.request, max_size(ipn_tka_rpc.request_used, ipn_tka_rpc.w.len));
    crypto_wipe(ipn_tka_rpc_buf.reply, ipn_tka_rpc.reply_used);
    ipn_tka_rpc.request_used = ipn_tka_rpc.reply_used = ipn_tka_rpc.w.len = 0;
}

void ipn_tka_rpc_release(enum ipn_tka_owner who)
{
    uint8_t *at = memchr(ipn_tka_lease.queue, who, ipn_tka_lease.nqueue);
    if (ipn_tka_lease.holder == who + 1) {
        wipe();
        ipn_tka_lease.holder = 0;
    } else if (at)
        memmove(at, at + 1, --ipn_tka_lease.nqueue - (size_t)(at - ipn_tka_lease.queue));
    grant();
}

uint8_t *ipn_tka_rpc_scratch(enum ipn_tka_owner who)
{
    if (ipn_tka_lease.holder != who + 1)
        abort(); /* only the holder has the buffers */
    return ipn_tka_rpc_buf.scratch;
}

struct json_w *ipn_tka_rpc_begin(enum ipn_tka_owner who)
{
    char key[73];
    if (ipn_tka_lease.holder != who + 1 || ipn_tka_rpc.busy)
        abort(); /* the holder's steps follow one another */
    ipn_node_public_text(key);
    ipn_tka_rpc.request_used = max_size(ipn_tka_rpc.request_used, ipn_tka_rpc.w.len);
    json_w_init(&ipn_tka_rpc.w, ipn_tka_rpc_buf.request, sizeof ipn_tka_rpc_buf.request);
    json_obj(&ipn_tka_rpc.w);
    json_key(&ipn_tka_rpc.w, "Version");
    json_raw(&ipn_tka_rpc.w, TS_CAP_VERSION, sizeof TS_CAP_VERSION - 1);
    json_key_str(&ipn_tka_rpc.w, "NodeKey", key);
    return &ipn_tka_rpc.w;
}

/* body is reply, which control fills. */
static void on_reply(void *ctx, unsigned status, const char *body, size_t n)
{
    (void)ctx;
    ipn_tka_rpc.busy = 0;
    /* With no body, control may have written part of one. */
    size_t written = sizeof ipn_tka_rpc_buf.reply;
    if (body)
        written = n < sizeof ipn_tka_rpc_buf.reply ? n + 1 : n;
    ipn_tka_rpc.reply_used = max_size(ipn_tka_rpc.reply_used, written);
    if (n >= sizeof ipn_tka_rpc_buf.reply) {
        ipn_tka_rpc.error(status, NULL, 0,
                          IPN_TKA_LIMIT_REPLY); /* cut short; the reference takes any size */
    } else if (status != 200 || !json_valid(body, n)) {
        ipn_tka_rpc_buf.reply[n] = 0;
        ipn_tka_rpc.error(status, body ? body : "", body ? n : 0, NULL);
    } else {
        ipn_tka_rpc_buf.reply[n] = 0;
        ipn_tka_rpc.reply(body, n);
    }
}

void ipn_tka_rpc_send(const char *path, ipn_tka_rpc_reply *done, ipn_tka_rpc_error *failed)
{
    json_obj_end(&ipn_tka_rpc.w);
    const struct control_rpc req = {.method = "GET",
                                    .path = path,
                                    .body = ipn_tka_rpc_buf.request,
                                    .len = ipn_tka_rpc.w.len,
                                    .style = CONTROL_REQUEST_RAW,
                                    .reply = ipn_tka_rpc_buf.reply,
                                    .reply_cap = sizeof ipn_tka_rpc_buf.reply};
    if (ipn_tka_rpc.w.overflow) {
        failed(0, NULL, 0, IPN_TKA_LIMIT_REQUEST);
        return;
    }
    ipn_tka_rpc.reply = done;
    ipn_tka_rpc.error = failed;
    ipn_tka_rpc.busy = 1;
    if (control_noise_post(&req, on_reply, NULL)) {
        ipn_tka_rpc.busy = 0;
        failed(0, NULL, 0, NULL);
    }
}

int ipn_tka_rpc_put_aum(void *ctx, const struct tka_aum *a)
{
    struct json_w *w = ctx;
    json_base64(w, a->raw, a->len, JSON_BASE64_STD);
    return w->overflow ? TKA_ELIMIT : 0;
}

struct ipn_tka_outcome ipn_tka_rpc_load_aum(const char *v, size_t n, struct tka_aum *out)
{
    size_t len;
    if (!json_value_base64(v, n, ipn_tka_rpc_buf.scratch, sizeof ipn_tka_rpc_buf.scratch, &len))
        return ipn_tka_outcome_of(tka_aum_load(out, ipn_tka_rpc_buf.scratch, len));
    /* Too long for aum_blob: an AUM the reference would take. */
    size_t chars = n > 2 ? n - 2 : 0, pad = 0;
    while (pad < 2 && pad < chars && v[n - 2 - pad] == '=')
        pad++;
    return ipn_tka_outcome_failed(
        chars % 4 == 0 && chars / 4 * 3 - pad > sizeof ipn_tka_rpc_buf.scratch ? TKA_LIMIT_AUM
                                                                               : NULL);
}

void ipn_tka_rpc_error_text(char *out, size_t cap, unsigned status, const char *body, size_t n,
                            const char *limit)
{
    if (limit)
        fmt(out, cap, TKA_LIMIT_TEXT("%s"), limit);
    else if (!status)
        fmt(out, cap, "resp: no reply from the control server");
    else if (status != 200)
        fmt(out, cap, "request returned (%u): %.*s", status, (int)n, body);
    else
        fmt(out, cap, "decoding JSON: unexpected reply");
}
