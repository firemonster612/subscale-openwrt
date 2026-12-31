/* tailscale up's start request: the auth key it reads, the body it sends and the calls that
 * start the backend, after cmd/tailscale/cli/up.go. */
/* Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/go_errno.h"
#include "base/lit.h"
#include "base/utf8.h"
#include "cli/cli.h"
#include "cli/cli_http.h"
#include "cli/cli_identity.h"
#include "cli/cli_oauth.h"
#include "cli/cli_prefs.h"
#include "cli/cli_scratch.h"
#include "cli/cli_up.h"
#include "crypto/crypto.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include "tka/tka_authkey.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

int cli_login_file_read(const char *path, char *key, size_t cap, size_t *len)
{
    key[0] = 0;
    int fd;
    do {
        fd = open(path, O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0)
        return cli_fail("open %s: %s", path, go_errno_text(errno));
    size_t n = 0;
    ssize_t got;
    do {
        got = read(fd, key + n, cap - n);
        if (got > 0)
            n += (size_t)got;
    } while ((got > 0 && n < cap) || (got < 0 && errno == EINTR));
    int error = errno;
    close(fd);
    if (got < 0 || n == cap) {
        crypto_wipe(key, n);
        if (got < 0)
            return cli_fail("read %s: %s", path, go_errno_text(error));
        return cli_fail("read %s: this client's limit of %zu bytes was exceeded", path, cap - 1);
    }

    size_t first = n, end = n;
    for (size_t i = 0; i < n;) {
        uint32_t c;
        unsigned width = utf8_decode((const uint8_t *)key + i, n - i, &c);
        size_t next = i + (width ? width : 1);
        if (!utf8_is_space(c)) {
            if (first == n)
                first = i;
            end = next;
        }
        i = next;
    }
    *len = end - first;
    memmove(key, key + first, *len);
    key[*len] = 0;
    return 0;
}

int cli_auth_key_read(const char *path, char *key, size_t *len)
{
    return cli_login_file_read(path, key, TKA_AUTHKEY_MAX + 1, len);
}

int cli_up_request(struct json_w *w, const struct ipn_prefs *p, const char *key, size_t key_len)
{
    cli_json_body_take(w);
    json_obj(w);
    json_key_str(w, "FrontendLogID", "");
    json_key(w, "UpdatePrefs");
    ipn_prefs_write(w, p, IPN_PREFS_RAW, NULL);
    json_key(w, "AuthKey");
    json_str(w, key, key_len);
    json_obj_end(w);
    return w->overflow ? cli_fail("start request JSON is too large") : 0;
}

int cli_up_start(const struct ipn_prefs *p, const char *auth_key, enum cli_up_login login)
{
    if (cli_pref_check(p))
        return 1;
    char file_key[TKA_AUTHKEY_MAX + 1], resolved[TKA_AUTHKEY_MAX + 1] = "";
    size_t key_len = strlen(auth_key);
    if (!strncmp(auth_key, LIT("file:"))) {
        if (cli_auth_key_read(auth_key + 5, file_key, &key_len))
            return 1;
        auth_key = file_key;
    }
    int failed = cli_oauth_key(p, auth_key, resolved);
    int oauth_secret = cli_oauth_secret(auth_key);
    if (!failed && (!*auth_key || oauth_secret) && !*resolved)
        failed = cli_identity_key(p, resolved);
    if (failed) {
        crypto_wipe(file_key, sizeof file_key);
        crypto_wipe(resolved, sizeof resolved);
        return 1;
    }
    if (*resolved || oauth_secret) {
        auth_key = resolved;
        key_len = strlen(resolved);
    }
    struct json_w w;
    struct lc_response r;
    failed = cli_up_request(&w, p, auth_key, key_len);
    crypto_wipe(file_key, sizeof file_key);
    crypto_wipe(resolved, sizeof resolved);
    if (!failed)
        failed = lc_post("/localapi/v0/start", w.buf, w.len, 204, &r);
    crypto_wipe(w.buf, w.len);
    cli_json_body_give();
    if (failed)
        return 1;
    return login == CLI_UP_LOGIN_INTERACTIVE
        ? lc_post("/localapi/v0/login-interactive", NULL, 0, 204, &r)
        : 0;
}
