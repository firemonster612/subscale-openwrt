/* Write changed network map cache records directly to their key's file.
 * Ported from Tailscale ipn/ipnlocal/netmapcache.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/key.h"
#include "base/log.h"
#include "ipn/ipn.h"
#include "ipn/ipn_cache_store.h"
#include "netmap/netmap.h"
#include "netmap/netmap_json.h"
#include "netmap/netmap_watch.h"
#include "proto/json_write.h"
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

struct cache_record {
    const struct netmap *map;
    const struct nm_node *node;
    const struct nm_user *user;
    enum ipn_cache_section section;
    uint16_t home;
};

enum cache_output_mode {
    CACHE_COMPARE,
    CACHE_WRITE
};

struct cache_output {
    char data[2048];
    size_t used;
    enum cache_output_mode mode;
    int fd, error;
};

static void misc_fields(struct json_w *w, const struct netmap *m)
{
    const struct nm_state *s = netmap_state(m);
    struct machine_public machine;
    char key[KEY_MACHINE_TEXT_MAX];
    ipn_machine_public(&machine);
    key_machine_text(key, &machine);
    json_key_str(w, "MachineKey", key);
    json_key_bool(w, "CollectServices", s->debug_collect_services == 2);
    netmap_json_misc(w, m);
}

static __attribute__((noinline)) void record_json(struct json_w *w, const struct cache_record *r)
{
    const struct netmap *m = r->map;
    const struct nm_state *s = netmap_state(m);
    json_obj(w);
    switch (r->section) {
    case CACHE_MISC:
        misc_fields(w, m);
        break;
    case CACHE_SELF: {
        struct nm_node self = *netmap_self(m);
        self.home_derp = r->home;
        json_key(w, "Node");
        netmap_json_node(w, m, &self);
        break;
    }
    case CACHE_PEER:
        json_key(w, "Node");
        netmap_json_node_view(w, m, r->node);
        break;
    case CACHE_DNS:
        json_key(w, "DNS");
        netmap_json_dns(w, m, netmap_at(m, s->dns));
        break;
    case CACHE_DERP:
        json_key(w, "DERPMap");
        netmap_json_derp(w, m, netmap_at(m, s->derp));
        break;
    case CACHE_FILTER:
        json_key(w, "Rules");
        if (s->filters.first.off)
            netmap_json_filter_rules(w, m);
        else
            json_null(w);
        break;
    case CACHE_SSH:
        json_key(w, "SSHPolicy");
        netmap_json_ssh(w, m);
        break;
    case CACHE_USER:
        json_key(w, "UserProfile");
        netmap_json_user(w, m, r->user);
        break;
    }
    json_obj_end(w);
}

static int compare(struct cache_output *out)
{
    char buf[sizeof out->data];
    size_t used = 0;
    while (used < out->used) {
        ssize_t n = read(out->fd, buf + used, out->used - used);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        used += (size_t)n;
    }
    return memcmp(out->data, buf, used) ? -1 : 0;
}

static void flush(struct cache_output *out)
{
    if (!out->used || out->error)
        return;
    out->error =
        out->mode == CACHE_COMPARE ? compare(out) : write_all(out->fd, out->data, out->used);
    out->used = 0;
}

static void output(void *ctx, const char *data, size_t n)
{
    struct cache_output *out = ctx;
    while (n && !out->error) {
        size_t cap = sizeof out->data - out->used;
        size_t take = n < cap ? n : cap;
        memcpy(out->data + out->used, data, take);
        out->used += take;
        if (out->used == sizeof out->data)
            flush(out);
        data += take;
        n -= take;
    }
}

static int emit(struct cache_output *out, const struct cache_record *r, size_t *len)
{
    struct json_w w = {.write = output, .ctx = out};
    record_json(&w, r);
    if (len)
        *len = w.len;
    flush(out);
    return out->error || w.overflow ? -1 : 0;
}

static int store(int dir, const char *key, const struct cache_record *r)
{
    char name[IPN_CACHE_NAME_CAP];
    if (ipn_cache_name(name, key))
        return -1;
    struct cache_output out = {.mode = CACHE_COMPARE};
    int fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
            close(fd);
            return -1;
        }
        /* Equal when every emitted byte matched and the file ends there. */
        out.fd = fd;
        size_t len;
        int same = !emit(&out, r, &len) && st.st_size == (off_t)len;
        close(fd);
        if (same)
            return 0;
    } else if (errno != ENOENT) {
        return -1;
    }
    fd =
        openat(dir, name, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd < 0)
        return -1;
    out.mode = CACHE_WRITE;
    out.fd = fd;
    out.used = 0;
    out.error = 0;
    int rc = emit(&out, r, NULL);
    if (close(fd))
        rc = -1;
    if (rc)
        unlinkat(dir, name, 0);
    return rc;
}

int ipn_cache_write_self(int dir, const struct netmap *m, uint16_t home)
{
    static const enum ipn_cache_section order[] = {CACHE_MISC, CACHE_DNS,    CACHE_DERP,
                                                   CACHE_SELF, CACHE_FILTER, CACHE_SSH};
    struct cache_record r = {.map = m, .home = home};
    for (size_t i = 0; i < sizeof order / sizeof order[0]; i++) {
        r.section = order[i];
        if (r.section == CACHE_SSH && !ipn_cache_has_ssh(m))
            continue;
        if (store(dir, ipn_cache_fixed_keys[r.section], &r))
            return -1;
    }
    return 0;
}

static int peer_key(char key[IPN_CACHE_KEY_CAP], const struct netmap *m, const struct nm_node *peer)
{
    return fmt(key, IPN_CACHE_KEY_CAP, IPN_CACHE_PEER_PREFIX "%s",
               netmap_string(m, peer->stable_id)) < IPN_CACHE_KEY_CAP
        ? 0
        : -1;
}

static int store_peer(void *ctx, const struct netmap *m, const struct nm_node *peer)
{
    int dir = *(const int *)ctx;
    char key[IPN_CACHE_KEY_CAP];
    struct cache_record r = {.map = m, .node = peer, .section = CACHE_PEER};
    return peer_key(key, m, peer) ? -1 : store(dir, key, &r);
}

static int remove_peer(void *ctx, const struct netmap *m, const struct nm_node *peer)
{
    int dir = *(const int *)ctx;
    char key[IPN_CACHE_KEY_CAP], name[IPN_CACHE_NAME_CAP];
    if (peer_key(key, m, peer) || ipn_cache_name(name, key))
        return -1;
    return unlinkat(dir, name, 0) && errno != ENOENT ? -1 : 0;
}

int ipn_cache_write(int dir, const struct netmap *m, uint16_t home)
{
    if (ipn_cache_write_self(dir, m, home))
        goto discard;
    const struct nm_state *s = netmap_state(m);
    for (const struct nm_node *p = netmap_first(m, s->peers); p; p = netmap_next(m, p))
        if (store_peer(&dir, m, p))
            goto discard;
    for (const struct nm_user *u = netmap_first(m, s->users); u; u = netmap_next(m, u)) {
        if (!ipn_cache_user_referenced(m, u->id))
            continue;
        char key[32];
        fmt(key, sizeof key, IPN_CACHE_USER_PREFIX "%lld", (long long)u->id);
        struct cache_record r = {.map = m, .user = u, .section = CACHE_USER};
        if (store(dir, key, &r))
            goto discard;
    }
    if (!ipn_cache_prune(dir, m))
        return 0;

discard:
    /* A partially written map can still have revoked permissions and peers. */
    if (ipn_cache_prune(dir, NULL))
        log_printf("ipn: discarding incomplete network map cache failed");
    return -1;
}

int ipn_cache_write_delta(int dir, const struct netmap *m)
{
    char self[IPN_CACHE_NAME_CAP];
    if (ipn_cache_name(self, ipn_cache_fixed_keys[CACHE_SELF]) || faccessat(dir, self, F_OK, 0))
        return -1;
    return netmap_watch_cache_delta(m, store_peer, remove_peer, &dir);
}
