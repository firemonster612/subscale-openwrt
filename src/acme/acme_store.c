#define _GNU_SOURCE
/* Store Linux certificate chains and private keys under the Tailscale var root. */
/* Ported from Tailscale v1.104.7; Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "acme/acme_store.h"
#include "acme/acme_crypto.h"
#include "acme/acme_domain.h"
#include "acme/acme_pair.h"
#include "base/atomic_file.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/fs.h"
#include "base/go_errno.h"
#include "base/lit.h"
#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

enum {
    ACME_STORE_PATH_MAX = 800 /* the directory, "/wildcard_.", a domain and an extension */
};
static char acme_store_dir[512], acme_store_error[512];
static const char *error(const char *op, const char *path)
{
    fmt(acme_store_error, sizeof acme_store_error, "%s %s: %s", op, path, go_errno_text(errno));
    return acme_store_error;
}
void acme_store_init(const char *statedir, const char *state)
{
    acme_store_dir[0] = 0;
    size_t n;
    if (*statedir)
        n = fmt(acme_store_dir, sizeof acme_store_dir, "%s/certs", statedir);
    else if (strncmp(state, LIT("mem:")) != 0) {
        const char *slash = strrchr(state, '/');
        n = fmt(acme_store_dir, sizeof acme_store_dir, "%.*s/certs",
                slash ? (int)(slash - state) : 1, slash ? state : ".");
    } else
        return;
    if (n >= sizeof acme_store_dir)
        acme_store_dir[0] = 0;
}
const char *acme_store_open(void)
{
    if (!*acme_store_dir)
        return "no TailscaleVarRoot";
    size_t failed;
    if (!fs_mkdir_all(acme_store_dir, 0700, &failed))
        return NULL;
    fmt(acme_store_error, sizeof acme_store_error, "mkdir %.*s: %s", (int)failed, acme_store_dir,
        go_errno_text(errno));
    return acme_store_error;
}
static int read_file(const char *path, char *out, size_t cap, size_t *len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return errno == ENOENT ? 1 : -1;
    *len = 0;
    int rc = 0;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > cap) {
        errno = EFBIG;
        rc = -1;
    }
    while (!rc) {
        char extra;
        ssize_t n = read(fd, *len < cap ? out + *len : &extra, *len < cap ? cap - *len : 1);
        if (n < 0 && errno == EINTR)
            continue;
        if (!n)
            break;
        if (n < 0 || *len == cap) {
            if (n > 0)
                errno = EFBIG;
            rc = -1;
            break;
        }
        *len += (size_t)n;
    }
    int saved = errno;
    close(fd);
    errno = saved;
    return rc;
}
static const char *write_file(const char *path, const char *data, size_t len, mode_t mode)
{
    return atomic_file_write(path, data, len, mode) ? error("write", path) : NULL;
}
static void cert_path(char out[ACME_STORE_PATH_MAX], const char *domain, const char *ext)
{
    fmt(out, ACME_STORE_PATH_MAX, "%s/%s%s.%s", acme_store_dir,
        !strncmp(domain, LIT("*.")) ? "wildcard_." : "",
        !strncmp(domain, LIT("*.")) ? domain + 2 : domain, ext);
}
const char *acme_store_account(EVP_PKEY **key)
{
    const char *err = acme_store_open();
    if (err)
        return err;
    char path[ACME_STORE_PATH_MAX], pem[ACME_ACCOUNT_KEY_MAX];
    size_t len;
    fmt(path, sizeof path, "%s/acme-account.key.pem", acme_store_dir);
    int rc = read_file(path, pem, sizeof pem, &len);
    if (rc < 0)
        return error("open", path);
    if (!rc) {
        *key = acme_key_read(pem, len);
        OPENSSL_cleanse(pem, sizeof pem);
        return *key ? NULL : "acme/autocert: invalid account key found in cache";
    }
    *key = acme_key_new();
    len = *key ? acme_key_pem(*key, pem) : 0;
    err = len ? write_file(path, pem, len, 0600) : "generating ACME account key";
    OPENSSL_cleanse(pem, sizeof pem);
    return err;
}
enum acme_cache acme_store_read(const char *domain, struct acme_pair *pair, const char **err)
{
    *err = acme_store_open();
    return *err ? ACME_CACHE_DIR_ERROR : acme_store_read_open(domain, pair, err);
}
enum acme_cache acme_store_read_open(const char *domain, struct acme_pair *pair, const char **err)
{
    if (!acme_domain_syntax(domain)) {
        size_t n = fmt_copy(acme_store_error, sizeof acme_store_error, "invalid domain ");
        flag_quote(acme_store_error + n, sizeof acme_store_error - n, domain);
        *err = acme_store_error;
        return ACME_CACHE_ERROR;
    }
    char path[ACME_STORE_PATH_MAX];
    cert_path(path, domain, "crt");
    int rc = read_file(path, pair->cert, sizeof pair->cert, &pair->cert_len);
    if (!rc) {
        cert_path(path, domain, "key");
        rc = read_file(path, pair->key, sizeof pair->key, &pair->key_len);
    }
    if (rc < 0) {
        *err = error("open", path);
        return ACME_CACHE_ERROR;
    }
    if (rc)
        return ACME_CACHE_MISS;
    return acme_pair_load_validity(domain, pair, time(NULL)) ? ACME_CACHE_HIT : ACME_CACHE_EXPIRED;
}
const char *acme_store_write(const char *domain, const struct acme_pair *pair)
{
    char path[ACME_STORE_PATH_MAX];
    const char *err = acme_store_open();
    if (err)
        return err;
    cert_path(path, domain, "key");
    err = write_file(path, pair->key, pair->key_len, 0600);
    if (err)
        return err;
    cert_path(path, domain, "crt");
    return write_file(path, pair->cert, pair->cert_len, 0644);
}
