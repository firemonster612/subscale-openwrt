/* Load or generate the Linux tailscaled host keys and publish authorized-key lines.
 * Host key rules from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "ssh/ssh_hostkey.h"
#include "base/base64.h"
#include "base/fmt.h"
#include "base/fs.h"
#include "base/lit.h"
#include "crypto/crypto.h"
#include "crypto/crypto_ssh.h"
#include "proto/json_write.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_hostkey_internal.h"
#include <errno.h>
#include <fcntl.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static char ssh_key_dir[256];
static EVP_PKEY *ssh_keys[SSH_HOSTKEY_TYPES];
/* Each host key type's file suffix, wire name, and the algorithm its advertised line uses. */
static const struct {
    const char *file, *name;
    enum crypto_ssh_algorithm algorithm;
} ssh_hostkey_types[SSH_HOSTKEY_TYPES] = {
    [SSH_HOSTKEY_RSA] = {"rsa", "ssh-rsa", CRYPTO_SSH_RSA256},
    [SSH_HOSTKEY_P256] = {"ecdsa", "ecdsa-sha2-nistp256", CRYPTO_SSH_P256},
    [SSH_HOSTKEY_ED25519] = {"ed25519", "ssh-ed25519", CRYPTO_SSH_ED25519}};

/* The key that signs for a negotiated algorithm; both RSA hashes use the RSA key. */
static enum ssh_hostkey_type key_type(enum crypto_ssh_algorithm algorithm)
{
    if (algorithm == CRYPTO_SSH_ED25519)
        return SSH_HOSTKEY_ED25519;
    if (algorithm == CRYPTO_SSH_P256)
        return SSH_HOSTKEY_P256;
    return SSH_HOSTKEY_RSA;
}

void ssh_hostkey_init(const char *statedir, const char *state_path)
{
    for (unsigned i = 0; i < SSH_HOSTKEY_TYPES; i++) {
        EVP_PKEY_free(ssh_keys[i]);
        ssh_keys[i] = NULL;
    }
    ssh_key_dir[0] = 0;
    if (*statedir) {
        if (fmt(ssh_key_dir, sizeof ssh_key_dir, "%s/ssh", statedir) >= sizeof ssh_key_dir)
            ssh_key_dir[0] = 0;
    } else if (strncmp(state_path, LIT("mem:")) != 0) {
        const char *slash = strrchr(state_path, '/');
        size_t n = slash ? (size_t)(slash - state_path) : 1;
        if (fmt(ssh_key_dir, sizeof ssh_key_dir, "%.*s/ssh", (int)n, slash ? state_path : ".") >=
            sizeof ssh_key_dir)
            ssh_key_dir[0] = 0;
    }
}

static EVP_PKEY *read_key(const char *path)
{
    uint8_t pem[8192];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    size_t used = 0;
    ssize_t n;
    while (used < sizeof pem && (n = read(fd, pem + used, sizeof pem - used)) != 0) {
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return NULL;
        }
        used += (size_t)n;
    }
    close(fd);
    BIO *bio = BIO_new_mem_buf(pem, (int)used);
    EVP_PKEY *key = bio ? PEM_read_bio_PrivateKey(bio, NULL, NULL, "") : NULL;
    BIO_free(bio);
    if (!key) {
        bio = BIO_new_mem_buf(pem, (int)used);
        char *name = NULL, *header = NULL;
        unsigned char *data = NULL;
        long len = 0;
        if (bio && PEM_read_bio(bio, &name, &header, &data, &len) &&
            !strcmp(name, "OPENSSH PRIVATE KEY"))
            key = ssh_hostkey_openssh(data, (size_t)len);
        OPENSSL_free(name);
        OPENSSL_free(header);
        OPENSSL_clear_free(data, len > 0 ? (size_t)len : 0);
        BIO_free(bio);
    }
    crypto_wipe(pem, sizeof pem);
    return key;
}

static EVP_PKEY *create_key(enum ssh_hostkey_type typ, const char *path)
{
    EVP_PKEY *key;
    if (typ == SSH_HOSTKEY_RSA)
        key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    else if (typ == SSH_HOSTKEY_P256)
        key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    else
        key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    BIO *bio = BIO_new(BIO_s_mem());
    char *pem = NULL;
    int ok = key && bio && PEM_write_bio_PKCS8PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL);
    long n = ok ? BIO_get_mem_data(bio, &pem) : 0;
    int fd = n > 0 ? open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600) : -1;
    ok = fd >= 0 && !write_all(fd, pem, (size_t)n);
    if (fd >= 0) {
        if (close(fd))
            ok = 0;
        if (!ok)
            unlink(path);
    }
    if (pem && n > 0)
        crypto_wipe(pem, (size_t)n);
    BIO_free(bio);
    if (!ok) {
        EVP_PKEY_free(key);
        return NULL;
    }
    return key;
}

static int load_keys(void)
{
    for (unsigned i = 0; i < SSH_HOSTKEY_TYPES; i++) {
        if (ssh_keys[i])
            continue;
        char path[320];
        if (!geteuid()) {
            fmt(path, sizeof path, "/etc/ssh/ssh_host_%s_key", ssh_hostkey_types[i].file);
            ssh_keys[i] = read_key(path);
        }
        if (ssh_keys[i])
            continue;
        if (fs_mkdir_all(ssh_key_dir, 0700, NULL))
            return -1;
        fmt(path, sizeof path, "%s/ssh_host_%s_key", ssh_key_dir, ssh_hostkey_types[i].file);
        ssh_keys[i] = read_key(path);
        if (!ssh_keys[i]) {
            struct stat st;
            if (!stat(path, &st) || errno != ENOENT)
                return -1;
            ssh_keys[i] = create_key((enum ssh_hostkey_type)i, path);
        }
        if (!ssh_keys[i])
            return -1;
    }
    return 0;
}

static int put_bn(struct ssh_writer *w, EVP_PKEY *key, const char *name)
{
    BIGNUM *bn = NULL;
    uint8_t bytes[512];
    int ok = EVP_PKEY_get_bn_param(key, name, &bn) && BN_num_bytes(bn) <= (int)sizeof bytes;
    int n = ok ? BN_bn2bin(bn, bytes) : -1;
    BN_free(bn);
    return n > 0 ? ssh_wire_put_mpint(w, (struct ssh_slice){bytes, (size_t)n}) : -1;
}

int ssh_hostkey_public(uint8_t *out, size_t capacity, enum crypto_ssh_algorithm algorithm)
{
    if (load_keys())
        return -1;
    enum ssh_hostkey_type typ = key_type(algorithm);
    uint8_t pub[65];
    struct ssh_writer w = {out, 0, capacity};
    const char *name = ssh_hostkey_types[typ].name;
    if (ssh_wire_put_string(&w, (struct ssh_slice){(const uint8_t *)name, strlen(name)}))
        return -1;
    EVP_PKEY *key = ssh_keys[typ];
    if (typ == SSH_HOSTKEY_RSA) {
        if (put_bn(&w, key, OSSL_PKEY_PARAM_RSA_E) || put_bn(&w, key, OSSL_PKEY_PARAM_RSA_N))
            return -1;
    } else {
        size_t n = sizeof pub;
        int ok = typ == SSH_HOSTKEY_P256
            ? EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof pub, &n)
            : EVP_PKEY_get_raw_public_key(key, pub, &n);
        if (!ok ||
            (typ == SSH_HOSTKEY_P256 &&
             ssh_wire_put_string(&w, (struct ssh_slice){(const uint8_t *)"nistp256", 8})) ||
            ssh_wire_put_string(&w, (struct ssh_slice){pub, n}))
            return -1;
    }
    return (int)w.n;
}
int ssh_hostkey_sign(uint8_t *out, size_t capacity, enum crypto_ssh_algorithm algorithm,
                     const uint8_t hash[32])
{
    enum ssh_hostkey_type typ = key_type(algorithm);
    return crypto_sign_ssh(out, capacity, ssh_keys[typ], algorithm, hash);
}
static int public_line(char out[768], enum ssh_hostkey_type typ)
{
    uint8_t blob[SSH_HOSTKEY_BLOB_MAX];
    int bytes = ssh_hostkey_public(blob, sizeof blob, ssh_hostkey_types[typ].algorithm);
    if (bytes < 0)
        return -1;
    size_t n = fmt(out, 768, "%s ", ssh_hostkey_types[typ].name);
    base64_encode(out + n, blob, (size_t)bytes);
    return 0;
}

int ssh_hostkey_write(struct json_w *w)
{
    if (load_keys())
        return -1;
    char lines[SSH_HOSTKEY_TYPES][768];
    for (unsigned i = 0; i < SSH_HOSTKEY_TYPES; i++)
        if (public_line(lines[i], (enum ssh_hostkey_type)i))
            return -1;
    json_key(w, "sshHostKeys");
    json_arr(w);
    for (unsigned i = 0; i < SSH_HOSTKEY_TYPES; i++)
        json_str(w, lines[i], strlen(lines[i]));
    json_arr_end(w);
    return 0;
}
