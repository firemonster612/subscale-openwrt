/* Stream a profile's cached JSON records as one MapResponse, without buffering the map.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/byte_sink.h"
#include "base/lit.h"
#include "ipn/ipn_cache_store.h"
#include "netmap/netmap.h"
#include "proto/json.h"
#include "proto/json_write.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

struct cache_input {
    byte_sink_fn *feed;
    void *ctx;
    int error;
    uint32_t remaining;
};

static int send_json(struct cache_input *in, const char *json)
{
    return in->feed(in->ctx, (const uint8_t *)json, strlen(json));
}

static ssize_t read_chunk(int fd, void *buf, size_t cap)
{
    ssize_t n;
    do {
        n = read(fd, buf, cap);
    } while (n < 0 && errno == EINTR);
    return n;
}

static int open_record(int dir, const char *name, struct stat *st, struct cache_input *in)
{
    int fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;
    if (fstat(fd, st) || !S_ISREG(st->st_mode) || st->st_size < 0 || st->st_size > in->remaining) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    in->remaining -= (uint32_t)st->st_size;
    return fd;
}

/* Reject a non-object node or user and a shard that tries to close its enclosing response. */
static int value_token(void *ctx, enum json_tok tok, const char *s, size_t n, int truncated)
{
    (void)s;
    (void)n;
    (void)truncated;
    int *first = ctx;
    if (*first < 0)
        return 0;
    int bad = tok != (enum json_tok) * first && (tok != JSON_NULL || *first == JSON_OBJ);
    *first = -1;
    return bad;
}

/* The wrapper prefix and final brace are fixed by encoding/json.Marshal in v1.104.7.
 * Validate the value on its own as well as feeding it into the map decoder. */
static int read_value(int fd, off_t size, const char *prefix, int type, struct cache_input *in)
{
    uint8_t data[2048];
    size_t start = strlen(prefix);
    if (size <= (off_t)start + 1 || read_chunk(fd, data, start) != (ssize_t)start ||
        memcmp(data, prefix, start) != 0)
        return -1;
    struct json_parser parser;
    json_init(&parser, NULL, 0, value_token, &type);
    off_t left = size - (off_t)start;
    while (left) {
        size_t want = left < (off_t)sizeof data ? (size_t)left : sizeof data;
        ssize_t n = read_chunk(fd, data, want);
        if (n <= 0)
            return -1;
        left -= n;
        size_t take = (size_t)n;
        if (!left && data[--take] != '}')
            return -1;
        if (take && (json_feed(&parser, data, take) < 0 || in->feed(in->ctx, data, take)))
            return -1;
    }
    return json_feed(&parser, NULL, 0) == JSON_DONE ? 0 : -1;
}

struct cache_misc {
    struct json_parser parser;
    struct cache_input *input;
    struct json_w display;
    char head[53];
    uint8_t enabled, field;
};

enum misc_field {
    MISC_OTHER,
    MISC_DOMAIN,
    MISC_AUDIT_ID,
    MISC_DISPLAY,
    MISC_COLLECT,
    MISC_TKA_ENABLED,
    MISC_TKA_HEAD
};

static void misc_write(void *ctx, const char *data, size_t n)
{
    struct cache_input *in = ctx;
    if (!in->error)
        in->error = in->feed(in->ctx, (const uint8_t *)data, n);
}

static int misc_token(void *ctx, enum json_tok tok, const char *s, size_t n, int truncated)
{
    struct cache_misc *misc = ctx;
    unsigned depth = misc->parser.depth;
    if (misc->display.depth || (misc->field == MISC_DISPLAY && tok == JSON_OBJ && depth == 2)) {
        if (truncated)
            return -1;
        if (!misc->display.depth && send_json(misc->input, ",\"DisplayMessages\":"))
            return -1;
        json_w_token(&misc->display, tok, s, n);
        return misc->input->error || misc->display.overflow ||
            misc->display.len > NETMAP_METADATA_MAX;
    }
    if (depth != 1)
        return 0;
    if (tok == JSON_KEY) {
        misc->field = MISC_OTHER;
        if (n == sizeof "Domain" - 1 && !memcmp(s, LIT("Domain")))
            misc->field = MISC_DOMAIN;
        if (n == sizeof "DomainAuditLogID" - 1 && !memcmp(s, LIT("DomainAuditLogID")))
            misc->field = MISC_AUDIT_ID;
        if (n == sizeof "DisplayMessages" - 1 && !memcmp(s, LIT("DisplayMessages")))
            misc->field = MISC_DISPLAY;
        if (n == sizeof "CollectServices" - 1 && !memcmp(s, LIT("CollectServices")))
            misc->field = MISC_COLLECT;
        if (n == sizeof "TKAEnabled" - 1 && !memcmp(s, LIT("TKAEnabled")))
            misc->field = MISC_TKA_ENABLED;
        if (n == sizeof "TKAHead" - 1 && !memcmp(s, LIT("TKAHead")))
            misc->field = MISC_TKA_HEAD;
    } else if ((misc->field == MISC_DOMAIN || misc->field == MISC_AUDIT_ID) && tok == JSON_STR) {
        const char *key =
            misc->field == MISC_DOMAIN ? ",\"Domain\":" : ",\"DomainDataPlaneAuditLogID\":";
        if (truncated || send_json(misc->input, key))
            return -1;
        struct json_w w = {.write = misc_write, .ctx = misc->input};
        json_str(&w, s, n);
        return misc->input->error;
    } else if (misc->field == MISC_COLLECT && tok == JSON_TRUE) {
        return send_json(misc->input, ",\"CollectServices\":true");
    } else if (misc->field == MISC_TKA_ENABLED) {
        misc->enabled = tok == JSON_TRUE;
    } else if (misc->field == MISC_TKA_HEAD && tok == JSON_STR && n == sizeof misc->head - 1) {
        memcpy(misc->head, s, n);
    }
    return 0;
}

static int read_misc(int fd, off_t left, struct cache_input *in)
{
    struct cache_misc misc = {.input = in, .display = {.write = misc_write, .ctx = in}};
    char token[NETMAP_TOKEN_MAX];
    json_init(&misc.parser, token, sizeof token, misc_token, &misc);
    uint8_t data[2048];
    while (left) {
        size_t want = left < (off_t)sizeof data ? (size_t)left : sizeof data;
        ssize_t n = read_chunk(fd, data, want);
        if (n <= 0 || json_feed(&misc.parser, data, (size_t)n) < 0)
            return -1;
        left -= n;
    }
    if (json_feed(&misc.parser, NULL, 0) != JSON_DONE)
        return -1;
    if (misc.enabled || *misc.head) {
        if (send_json(in, ",\"TKAInfo\":{\"Head\":"))
            return -1;
        struct json_w w = {.write = misc_write, .ctx = in};
        json_str(&w, misc.head, strlen(misc.head));
        if (in->error || send_json(in, misc.enabled ? "}" : ",\"Disabled\":true}"))
            return -1;
    }
    return 0;
}

static int fixed_record(int dir, enum ipn_cache_section section, struct cache_input *in)
{
    static const char *const prefixes[] = {
        [CACHE_SELF] = "{\"Node\":",     [CACHE_DNS] = "{\"DNS\":",
        [CACHE_DERP] = "{\"DERPMap\":",  [CACHE_FILTER] = "{\"Rules\":",
        [CACHE_SSH] = "{\"SSHPolicy\":",
    };
    static const char *const fields[] = {
        [CACHE_SELF] = "\"Node\":",      [CACHE_DNS] = ",\"DNSConfig\":",
        [CACHE_DERP] = ",\"DERPMap\":",  [CACHE_FILTER] = ",\"PacketFilter\":",
        [CACHE_SSH] = ",\"SSHPolicy\":",
    };
    static const int types[] = {
        [CACHE_SELF] = JSON_OBJ,   [CACHE_DNS] = JSON_OBJ, [CACHE_DERP] = -1,
        [CACHE_FILTER] = JSON_ARR, [CACHE_SSH] = -1,
    };
    char name[IPN_CACHE_NAME_CAP];
    if (ipn_cache_name(name, ipn_cache_fixed_keys[section]))
        return -1;
    struct stat st;
    int fd = open_record(dir, name, &st, in);
    if (fd < 0)
        return errno == ENOENT && section != CACHE_SELF ? 0 : -1;
    int rc = section == CACHE_MISC ? read_misc(fd, st.st_size, in)
                                   : send_json(in, fields[section]) ||
            read_value(fd, st.st_size, prefixes[section], types[section], in);
    close(fd);
    return rc;
}

static int read_list(int dir, DIR *entries, enum ipn_cache_section section, struct cache_input *in)
{
    int peers = section == CACHE_PEER;
    const char *key_prefix = peers ? IPN_CACHE_PEER_PREFIX : IPN_CACHE_USER_PREFIX;
    const size_t key_len = strlen(key_prefix);
    if (send_json(in, peers ? ",\"Peers\":[" : ",\"UserProfiles\":["))
        return -1;
    int first = 1;
    rewinddir(entries);
    for (;;) {
        errno = 0;
        const struct dirent *e = readdir(entries);
        if (!e)
            return errno ? -1 : send_json(in, "]");
        char key[IPN_CACHE_KEY_CAP];
        if (ipn_cache_key(e->d_name, key) || strncmp(key, key_prefix, key_len) != 0)
            continue;
        struct stat st;
        int fd = open_record(dir, e->d_name, &st, in);
        if (fd < 0)
            return -1;
        int rc = (!first && send_json(in, ",")) ||
            read_value(fd, st.st_size, peers ? "{\"Node\":" : "{\"UserProfile\":", JSON_OBJ, in);
        close(fd);
        if (rc)
            return -1;
        first = 0;
    }
}

int ipn_cache_read(void *ctx, byte_sink_fn *feed, void *feed_ctx)
{
    int dir = *(const int *)ctx;
    struct cache_input in = {.feed = feed, .ctx = feed_ctx, .remaining = NETMAP_JSON_BYTES_MAX};
    if (send_json(&in, "{"))
        return -1;
    for (unsigned i = 0; i < CACHE_FIXED_COUNT; i++)
        if (fixed_record(dir, (enum ipn_cache_section)i, &in))
            return -1;
    int scan = openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (scan < 0)
        return -1;
    DIR *entries = fdopendir(scan);
    if (!entries) {
        close(scan);
        return -1;
    }
    int rc = read_list(dir, entries, CACHE_PEER, &in) || read_list(dir, entries, CACHE_USER, &in) ||
        send_json(&in, "}");
    closedir(entries);
    return rc;
}
