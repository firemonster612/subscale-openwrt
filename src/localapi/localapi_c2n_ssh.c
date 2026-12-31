/* The c2n SSH username hints: the operator and /etc/passwd's login users (ssh).
 * Ported from Tailscale ssh/tailssh/c2n.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _POSIX_C_SOURCE 200809L
#include "base/fmt.h"
#include "base/lit.h"
#include "ipn/ipn.h"
#include "localapi/localapi_c2n.h"
#include "prefs/ipn_prefs.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    SSH_USERNAMES_DEFAULT = 10,
    SSH_USERNAMES_MAX = 100 /* maxSSHUsernameHints */
};
struct usernames {
    const char *exclude; /* the request's Exclude object, validated, or NULL */
    size_t exclude_len;
    int64_t max, count;
    struct json_w *w;
};
/* /etc/passwd as read, and the names hinted so far, NUL-separated: one request at a time. */
static char localapi_c2n_ssh_passwd[16384], localapi_c2n_ssh_seen[4096];

static int excluded(const struct usernames *u, const char *name)
{
    size_t cursor = 0, len;
    char key[256];
    const char *v;
    while (u->exclude &&
           (v = json_value_next(u->exclude, u->exclude_len, &cursor, key, sizeof key, &len)))
        if (!strcmp(key, name) && len == 4 && !memcmp(v, LIT("true")))
            return 1;
    return 0;
}
/* appendSSHUsernameHint; names repeat only as a duplicate of an earlier hint. */
static void add(struct usernames *u, const char *name, const char *seen, size_t seen_len)
{
    if (excluded(u, name) || !strcmp(name, "nobody") || !strcmp(name, "daemon") ||
        !strcmp(name, "sync") || u->count >= u->max)
        return;
    size_t n = strlen(name);
    for (const char *s = seen; s && s < seen + seen_len; s += strlen(s) + 1)
        if (!strcmp(s, name))
            return;
    if (!u->count)
        json_arr(u->w);
    json_str(u->w, name, n);
    u->count++;
}
static int ends_with(const char *s, size_t n, const char *suffix)
{
    size_t k = strlen(suffix);
    return n >= k && !memcmp(s + n - k, suffix, k);
}
/* /etc/passwd users with a login shell; names collect NUL-separated in seen. */
static void passwd_users(struct usernames *u, char *seen, size_t cap, size_t *used)
{
    char *text = localapi_c2n_ssh_passwd;
    int fd = open("/etc/passwd", O_RDONLY | O_CLOEXEC);
    ssize_t got = fd < 0 ? -1 : read(fd, text, sizeof localapi_c2n_ssh_passwd - 1);
    if (fd >= 0)
        close(fd);
    for (char *line = text, *end; got > 0 && line < text + got; line = end + 1) {
        end = memchr(line, '\n', (size_t)(text + got - line));
        if (!end)
            end = text + got;
        char *s = line;
        size_t n = (size_t)(end - line);
        while (n && strchr(" \t\r", *s))
            s++, n--;
        while (n && strchr(" \t\r", s[n - 1]))
            n--;
        char *colon = memchr(s, ':', n);
        if (!n || *s == '#' || *s == '_' || ends_with(s, n, "/nologin") ||
            ends_with(s, n, "/false") || !colon || (size_t)(colon - s) + 1 > cap - *used)
            continue;
        *colon = 0;
        add(u, s, seen, *used);
        memcpy(seen + *used, s, (size_t)(colon - s) + 1);
        *used += (size_t)(colon - s) + 1;
    }
}
void localapi_c2n_ssh_usernames(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    struct usernames u = {NULL, 0, SSH_USERNAMES_DEFAULT, 0, NULL};
    if (!strcmp(q->method, "POST")) {
        if (!json_valid(q->body, q->len)) {
            localapi_c2n_error(r, 400, "invalid JSON body");
            return;
        }
        size_t len;
        const char *max = json_value_member(q->body, q->len, "Max", &len);
        int64_t value;
        if (max && !json_parse_i64(max, len, &value) && value)
            u.max = value < SSH_USERNAMES_MAX ? value : SSH_USERNAMES_MAX;
        u.exclude = json_value_member(q->body, q->len, "Exclude", &u.exclude_len);
        if (u.exclude && *u.exclude != '{')
            u.exclude = NULL;
    }
    u.w = localapi_c2n_json(r);
    json_obj(u.w);
    json_key(u.w, "Usernames");
    const struct ipn_prefs *p = ipn_current_prefs();
    if (p->run_ssh) {
        char *seen = localapi_c2n_ssh_seen;
        size_t used = 0;
        if (*p->operator_user) {
            add(&u, p->operator_user, NULL, 0);
            used = (size_t)fmt_copy(seen, sizeof localapi_c2n_ssh_seen, p->operator_user) + 1;
        }
        passwd_users(&u, seen, sizeof localapi_c2n_ssh_seen, &used);
    }
    if (u.count)
        json_arr_end(u.w);
    else
        json_null(u.w);
    json_obj_end(u.w);
    localapi_c2n_json_end(r);
}
