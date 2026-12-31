/* PeerAPI diagnostics gated by canDebug, after Tailscale ipn/ipnlocal/peerapi.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/html.h"
#include "base/lit.h"
#include "magic/magic_debug.h"
#include "metrics/metrics.h"
#include "os/hostinfo.h"
#include "os/netmon.h"
#include "peerapi/peerapi_internal.h"
#include "proto/json_write.h"
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static char *const *peerapi_argv;

void peerapi_debug_set_argv(char *const *argv)
{
    peerapi_argv = argv;
}

static void strings(struct json_w *w, const char *key, char *const *values)
{
    json_key(w, key);
    if (!values || !*values) {
        json_null(w);
        return;
    }
    json_arr(w);
    for (; *values && !w->overflow; values++)
        json_str(w, *values, strlen(*values));
    json_arr_end(w);
}

static size_t env_page(char *out, size_t cap)
{
    struct json_w w;
    json_w_init(&w, out, cap - 1);
    json_obj(&w);
    json_key(&w, "Hostinfo");
    hostinfo_write(&w);
    json_key_u64(&w, "Uid", getuid());
    strings(&w, "Args", peerapi_argv);
    strings(&w, "Env", environ);
    json_obj_end(&w);
    if (w.overflow)
        return cap;
    out[w.len++] = '\n';
    return w.len;
}

static size_t interfaces_page(char *out, size_t cap)
{
    struct html_buf w = {.buf = out, .cap = cap};
    netmon_debug_interfaces(&w);
    return w.len;
}

static size_t magicsock_page(char *out, size_t cap)
{
    struct html_buf w = {.buf = out, .cap = cap};
    magic_debug_page(&w);
    return w.len;
}

static void render(struct peerapi_conn *c, const char *type, size_t (*body)(char *, size_t))
{
    const size_t cap = PEERAPI_COPY_LIMIT;
    char *out = mmap(NULL, cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (out != MAP_FAILED) {
        size_t n = body(out, cap);
        if (n < cap) {
            peerapi_reply_owned(c, type, (struct peerapi_mapping){out, cap}, n);
            return;
        }
        munmap(out, cap);
    }
    peerapi_error(c, 500, "debug response too large");
}

int peerapi_debug_dispatch(struct peerapi_conn *c)
{
    static const char html[] = "text/html; charset=utf-8";
    static const struct {
        const char *path, *type;
        size_t (*body)(char *, size_t);
    } routes[] = {
        {"/v0/env", "application/json", env_page},
        {"/v0/metrics", "text/plain", metrics_client},
        {"/v0/magicsock", html, magicsock_page},
        {"/v0/interfaces", html, interfaces_page},
        {"/v0/sockstats", html, NULL},
        {"/v0/goroutines", NULL, NULL},
        {"/v0/dnsfwd", NULL, NULL},
    };
    for (size_t i = 0; i < sizeof routes / sizeof *routes; i++) {
        if (strcmp(c->path, routes[i].path) != 0)
            continue;
        c->reply_date = 1;
        if (!peerapi_debug_allowed(c))
            peerapi_error(c, 403, "denied; no debug access");
        else if (routes[i].body)
            render(c, routes[i].type, routes[i].body);
        else if (routes[i].type)
            peerapi_reply(c, 200, html,
                          LIT("<!DOCTYPE html><h1>Socket Stats</h1>\n"
                              "Socket stats are not available for this client\n"));
        else
            peerapi_error(c, 500, "not wired up");
        return 1;
    }
    return 0;
}
