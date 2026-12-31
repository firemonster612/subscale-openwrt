/* The log ID file: logpolicy's LogsDir and Config, so a logs directory moves between
 * the reference and this daemon with its log ID.
 * After logpolicy/logpolicy.go and types/logid, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/atomic_file.h"
#include "base/fmt.h"
#include "base/fs.h"
#include "base/go_errno.h"
#include "base/hex.h"
#include "base/random.h"
#include "crypto/crypto.h"
#include "logtail/logtail_internal.h"
#include "proto/json.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    CONF_MAX = 1024, /* the reference's file is 197 bytes */
    DIR_MAX = 256
};

/* os.MkdirAll, which also requires the result to be a directory. */
static int mkdir_all(const char *dir, mode_t mode)
{
    char path[DIR_MAX];
    if (fmt_copy(path, sizeof path, dir) >= sizeof path || fs_mkdir_all(path, mode, NULL))
        return -1;
    struct stat st;
    return !stat(path, &st) && S_ISDIR(st.st_mode) ? 0 : -1;
}
static int use_dir(char *out, size_t cap, const char *a, const char *b)
{
    return a && *a && fmt(out, cap, "%s%s", a, b) < cap;
}
/* LogsDir on Linux: TS_LOGS_DIR when it is a directory, $STATE_DIRECTORY,
 * /var/lib/tailscale, the user cache directory, or the working directory unless it is /. */
static int logs_dir(char *out, size_t cap)
{
    struct stat st;
    const char *d = getenv("TS_LOGS_DIR");
    if (d && *d && !stat(d, &st) && S_ISDIR(st.st_mode) && use_dir(out, cap, d, ""))
        return 0;
    if (use_dir(out, cap, getenv("STATE_DIRECTORY"), ""))
        return 0;
    if (!mkdir_all("/var/lib/tailscale", 0700) && !access("/var/lib/tailscale", W_OK))
        return use_dir(out, cap, "/var/lib/tailscale", "") ? 0 : -1;
    if (use_dir(out, cap, getenv("XDG_CACHE_HOME"), "/Tailscale") ||
        use_dir(out, cap, getenv("HOME"), "/.cache/Tailscale"))
        return 0;
    return getcwd(out, cap) && strcmp(out, "/") != 0 ? 0 : -1;
}

struct conf {
    struct json_path path;
    char collection[64], private_hex[65], public_hex[65];
};
static int conf_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct conf *c = ctx;
    json_path_token(&c->path, t, s, n);
    if (t != JSON_STR || c->path.depth != 1)
        return 0;
    const char *key = c->path.key[1];
    char *dst = NULL;
    if (!strcmp(key, "Collection"))
        dst = c->collection;
    else if (!strcmp(key, "PrivateID"))
        dst = c->private_hex;
    else if (!strcmp(key, "PublicID"))
        dst = c->public_hex;
    size_t cap = dst == c->collection ? sizeof c->collection : sizeof c->private_hex;
    if (dst && !truncated && n < cap) {
        memcpy(dst, s, n);
        dst[n] = 0;
    }
    return 0;
}
static int read_conf(const char *path, struct conf *c)
{
    char text[CONF_MAX], scratch[128];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, text, sizeof text);
    close(fd);
    struct json_parser p;
    json_init(&p, scratch, sizeof scratch, conf_token, c);
    return n < 0 || (size_t)n >= sizeof text ||
            json_feed(&p, (const uint8_t *)text, (size_t)n) < 0 ||
            json_feed(&p, NULL, 0) != JSON_DONE
        ? -1
        : 0;
}
static void public_id(struct logtail_id *id)
{
    uint8_t sum[32];
    crypto_sha256_ctx h;
    crypto_sha256_init(&h);
    crypto_sha256_update(&h, id->private_id, sizeof id->private_id);
    crypto_sha256_final(&h, sum);
    hex_encode(id->private_hex, id->private_id, sizeof id->private_id);
    hex_encode(id->public_hex, sum, sizeof sum);
}
/* Config.Validate: NULL, or the reference's reason. */
static const char *validate(const char *path, struct logtail_id *id, char *why, size_t cap)
{
    static const uint8_t zero[32];
    struct conf c = {0};
    uint8_t public_bytes[32] = {0};
    memset(id->private_id, 0, sizeof id->private_id);
    /* An ID that is not 64 hex digits fails Unmarshal, so the config is nil. */
    if (read_conf(path, &c) ||
        (*c.private_hex &&
         (strlen(c.private_hex) != 64 || hex_decode(id->private_id, c.private_hex, 64))) ||
        (*c.public_hex &&
         (strlen(c.public_hex) != 64 || hex_decode(public_bytes, c.public_hex, 64))))
        return "config is nil";
    if (strcmp(c.collection, LOGTAIL_COLLECTION) != 0) {
        fmt(why, cap, "config collection \"%s\" does not match \"%s\"", c.collection,
            LOGTAIL_COLLECTION);
        return why;
    }
    if (!memcmp(id->private_id, zero, sizeof zero))
        return "config has zero PrivateID";
    public_id(id);
    hex_encode(c.public_hex, public_bytes, sizeof public_bytes);
    return strcmp(c.public_hex, id->public_hex) != 0 ? "config PrivateID does not match PublicID"
                                                     : NULL;
}
/* Config.Save: tab-indented JSON with no trailing newline, mode 0600 in a 0750 directory. */
static int save(const char *dir, const char *path, const struct logtail_id *id)
{
    char text[CONF_MAX];
    size_t n =
        fmt(text, sizeof text,
            "{\n\t\"Collection\": \"%s\",\n\t\"PrivateID\": \"%s\",\n\t\"PublicID\": \"%s\"\n}",
            LOGTAIL_COLLECTION, id->private_hex, id->public_hex);
    return mkdir_all(dir, 0750) ? -1 : atomic_file_write(path, text, n, 0600);
}
void logtail_id_load(struct logtail_id *id, char *note, size_t cap)
{
    char dir[DIR_MAX], path[DIR_MAX + 24], why[160];
    *note = 0;
    if (logs_dir(dir, sizeof dir) ||
        fmt(path, sizeof path, "%s/tailscaled.log.conf", dir) >= sizeof path) {
        random_bytes(id->private_id, sizeof id->private_id);
        public_id(id);
        fmt(note, cap, "logpolicy: no logs directory; using an unsaved log ID");
        return;
    }
    const char *invalid = validate(path, id, why, sizeof why);
    if (!invalid)
        return;
    size_t n = fmt(note, cap, "logpolicy.Config.Validate for %s: %s", path, invalid);
    random_bytes(id->private_id, sizeof id->private_id);
    public_id(id);
    if (save(dir, path, id) && n < cap)
        fmt(note + n, cap - n, "\nlogpolicy.Config.Save for %s: %s", path, go_errno_text(errno));
}
