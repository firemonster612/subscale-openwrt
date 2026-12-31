/* Each pinger PingRequest's result goes to the URL it came with, while another
 * PingRequest arrives in between; at most two run at once, and a stale one is
 * reclaimed. A c2n request is held while the previous c2n reply is sending. The
 * engine and control are answered here (--wrap: WRAP_unit_ipn_ping in
 * mk/unit.mk). */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/wrap.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "control/control.h"
#include "engine/engine.h"
#include "httpc/httpc.h"
#include "ipn/ipn_internal.h"
#include <string.h>

/* Pings the engine holds, answered by finish(). */
static struct {
    void (*done)(void *, const struct engine_ping_result *);
    void *ctx;
} pings[4];
static unsigned started, cancelled;
void __wrap_engine_ping(const struct netmap *nm, const struct netaddr *ip,
                        enum engine_ping_type type, int size,
                        void (*done)(void *, const struct engine_ping_result *), void *ctx)
{
    (void)nm;
    (void)ip;
    (void)size;
    CHECK(type == ENGINE_PING_DISCO && started < 4);
    pings[started].done = done;
    pings[started++].ctx = ctx;
}
WRAP_STUB(engine_ping);
void __wrap_engine_ping_cancel(void *ctx)
{
    CHECK(ctx);
    cancelled++;
}
WRAP_STUB(engine_ping_cancel);
static void finish(unsigned i)
{
    const struct engine_ping_result r = {.ip = "100.64.0.2", .latency_us = 1500};
    pings[i].done(pings[i].ctx, &r);
}

/* The last request sent to control. */
static char method[8], path[64], body[256];
static unsigned posts;
int __wrap_control_noise_request(const struct control_rpc *req, control_rpc_cb *cb, void *ctx)
{
    (void)cb;
    (void)ctx;
    CHECK(strlen(req->path) < sizeof path && req->len < sizeof body);
    strcpy(method, req->method);
    strcpy(path, req->path);
    memcpy(body, req->body ? req->body : "", req->len);
    body[req->len] = 0;
    posts++;
    return 0;
}
WRAP_STUB(control_noise_request);

static char referer[80];
static struct httpc_handler plain_handler;
int __wrap_httpc_start(struct httpc *c, const struct httpc_request *r,
                       const struct httpc_handler *h, uint8_t *tls_buffer, uint8_t *tx_buffer,
                       size_t tx_capacity)
{
    (void)c;
    CHECK(tls_buffer && tx_buffer && tx_capacity == HTTPC_TX_SIZE && r->headers_only);
    CHECK(strlen(r->head.target) < sizeof path && r->head.length < (int64_t)sizeof body);
    strcpy(method, r->head.method);
    strcpy(path, r->head.target);
    size_t len = r->head.length > 0 ? (size_t)r->head.length : 0;
    memcpy(body, r->body ? (const char *)r->body : "", len);
    body[len] = 0;
    referer[0] = 0;
    for (size_t i = 0; i < r->head.count; i++)
        if (!strcmp(r->head.headers[i].name, "Referer")) {
            CHECK(strlen(r->head.headers[i].value) < sizeof referer);
            strcpy(referer, r->head.headers[i].value);
        }
    plain_handler = *h;
    return 0;
}
WRAP_STUB(httpc_start);

/* The c2n reply in flight, and control's PingRequest queue. */
static control_rpc_cb *c2n_posted;
static void *c2n_ctx;
static unsigned c2n_posts, c2n_served, resumed;
int __wrap_control_noise_post(const struct control_rpc *req, control_rpc_cb *cb, void *ctx)
{
    CHECK_STR(req->path, "/c2n");
    CHECK_STR(req->method, "POST");
    CHECK(req->len < sizeof body);
    memcpy(body, req->body, req->len);
    body[req->len] = 0;
    c2n_posted = cb;
    c2n_ctx = ctx;
    c2n_posts++;
    return 0;
}
WRAP_STUB(control_noise_post);
void __wrap_control_ping_resume(void)
{
    resumed++;
}
WRAP_STUB(control_ping_resume);
static struct ipn_c2n_reply c2n_serve(uint8_t *request, size_t n, const char *url)
{
    (void)url;
    CHECK(request && n);
    c2n_served++;
    return (struct ipn_c2n_reply){.body = "a", .len = n};
}

static void request(const char *url, const char *types, int noise)
{
    struct netaddr ip;
    CHECK(!netaddr_parse(&ip, "100.64.0.2"));
    const struct control_ping pr = {.url = url, .types = types, .ip = &ip, .noise = noise};
    ipn_ping(NULL, &pr);
}
static void expect(const char *m, const char *p, const char *b)
{
    CHECK(!strcmp(method, m) && !strcmp(path, p) && !strcmp(body, b));
}

int main(void)
{
    const char *reply = "{\"Type\":\"disco\",\"IP\":\"100.64.0.2\",\"LatencySeconds\":0.0015}";
    /* A waits for its pong while B, a HEAD ping, is answered at its own URL. */
    request("/a", "disco", 1);
    request("https://control.test/b", "", 1);
    CHECK(posts == 1);
    expect("HEAD", "https://control.test/b", "");
    finish(0);
    CHECK(posts == 2);
    expect("POST", "/a", reply);

    /* Two pinger requests run at once; a third is dropped until one finishes. */
    request("/c", "disco", 1);
    request("/d", "disco", 1);
    request("/e", "disco", 1);
    CHECK(started == 3);
    finish(2);
    expect("POST", "/d", reply);
    request("/f", "disco", 1);
    CHECK(started == 4);

    /* Past the timeout the engine has given up on /c and /f: their jobs are reclaimed. */
    test_clock_skip(11000);
    started = 0;
    request("/g", "disco", 1);
    CHECK(started == 1 && cancelled == 1);
    finish(0);
    expect("POST", "/g", reply);

    request("https://example.test/a/result", "disco", 0);
    finish(1);
    expect("POST", "/a/result", reply);
    CHECK(!plain_handler.header(plain_handler.ctx, "location", "../moved?x=1"));
    plain_handler.done(plain_handler.ctx, 303, NULL);
    expect("GET", "/moved?x=1", "");
    CHECK_STR(referer, "https://example.test/a/result");
    plain_handler.done(plain_handler.ctx, 200, NULL);

    if (!UTS_HAS_C2N)
        return 0;

    /* A c2n request waits for the previous c2n reply, and control resumes after it. */
    const struct ipn_cb cb = {.c2n = c2n_serve};
    CHECK(!ipn_init("mem:", 0, &cb));
    uint8_t payload[] = "a";
    struct control_ping c2n = {.url = "/c2n", .types = "c2n", .payload = payload, .payload_len = 1};
    CHECK(!ipn_ping(NULL, &c2n) && c2n_posts == 1);
    CHECK(ipn_ping(NULL, &c2n) && c2n_posts == 1 && !resumed);
    c2n_posted(c2n_ctx, 200, NULL, 0);
    CHECK(resumed == 1);
    /* Netmap intake represents an overlong payload as empty. */
    c2n.payload_len = 0;
    CHECK(!ipn_ping(NULL, &c2n) && c2n_posts == 2 && c2n_served == 1);
    CHECK(!strncmp(body, "HTTP/1.1 413 ", 13));
    CHECK(strstr(body, "\r\n\r\nc2n request payload too large or missing\n"));
    return 0;
}
