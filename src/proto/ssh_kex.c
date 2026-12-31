/* Negotiate the SSH server subset and stream RFC 4253/8731 and hybrid KEX hashes. */
#include "proto/ssh_kex.h"
#include "base/bytes.h"
#include "crypto/crypto.h"
#include "crypto/crypto_ssh.h"
#include "proto/ssh_wire.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* KEXINIT after its type byte: a 16-byte cookie, the name-lists, then
 * first_kex_packet_follows and a reserved uint32. */
enum {
    KEXINIT_HEAD = 1 + SSH_KEXINIT_COOKIE_SIZE,
    KEXINIT_TAIL = 1 + 4,
    VERSION_MAX = 255 - 2,  /* an identification string without its CR LF */
    SECRET_MAX = 4 + 1 + 32 /* the secret as a string, or an mpint with a sign byte */
};
static const char kex_names[] = "mlkem768x25519-sha256,curve25519-sha256,"
                                "curve25519-sha256@libssh.org,kex-strict-s-v00@openssh.com";
static const char host_names[] = "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-256,rsa-sha2-512";
static const char cipher_name[] = "chacha20-poly1305@openssh.com";
static const char mac_name[] = "hmac-sha2-256-etm@openssh.com";

static struct ssh_slice text(const char *s)
{
    return (struct ssh_slice){(const uint8_t *)s, strlen(s)};
}

static struct ssh_slice next_name(struct ssh_slice *list)
{
    const uint8_t *end = memchr(list->p, ',', list->n);
    size_t n = end ? (size_t)(end - list->p) : list->n;
    struct ssh_slice result = {list->p, n};
    list->p += n + (end ? 1 : 0);
    list->n -= n + (end ? 1 : 0);
    return result;
}

static int equal(struct ssh_slice a, struct ssh_slice b)
{
    return a.n == b.n && !memcmp(a.p, b.p, a.n);
}

static int name_index(struct ssh_slice list, struct ssh_slice name)
{
    int i = 0;
    while (list.n) {
        if (equal(next_name(&list), name))
            return i;
        i++;
    }
    return -1;
}

static int choose(struct ssh_slice client, const char *server)
{
    while (client.n) {
        int i = name_index(text(server), next_name(&client));
        if (i >= 0)
            return i;
    }
    return -1;
}

int ssh_kex_build(uint8_t *out, size_t capacity, const uint8_t cookie[SSH_KEXINIT_COOKIE_SIZE])
{
    if (capacity < KEXINIT_HEAD)
        return -1;
    out[0] = SSH_MSG_KEXINIT;
    memcpy(out + 1, cookie, SSH_KEXINIT_COOKIE_SIZE);
    struct ssh_writer w = {out, KEXINIT_HEAD, capacity};
    const char *lists[SSH_KEXINIT_LISTS] = {
        [SSH_LIST_KEX] = kex_names,          [SSH_LIST_HOSTKEY] = host_names,
        [SSH_LIST_CIPHER_C2S] = cipher_name, [SSH_LIST_CIPHER_S2C] = cipher_name,
        [SSH_LIST_MAC_C2S] = mac_name,       [SSH_LIST_MAC_S2C] = mac_name,
        [SSH_LIST_COMPRESSION_C2S] = "none", [SSH_LIST_COMPRESSION_S2C] = "none",
        [SSH_LIST_LANGUAGE_C2S] = "",        [SSH_LIST_LANGUAGE_S2C] = ""};
    for (size_t i = 0; i < SSH_KEXINIT_LISTS; i++)
        if (ssh_wire_put_string(&w, text(lists[i])))
            return -1;
    if (w.cap - w.n < KEXINIT_TAIL)
        return -1;
    memset(out + w.n, 0, KEXINIT_TAIL);
    return (int)(w.n + KEXINIT_TAIL);
}

int ssh_kex_parse(struct ssh_kexinit *out, struct ssh_slice packet)
{
    if (packet.n < KEXINIT_HEAD || packet.n > SSH_PACKET_MAX || packet.p[0] != SSH_MSG_KEXINIT)
        return -1;
    struct ssh_kexinit parsed = {0};
    packet.p += KEXINIT_HEAD;
    packet.n -= KEXINIT_HEAD;
    for (size_t i = 0; i < SSH_KEXINIT_LISTS; i++)
        if (ssh_wire_string(&packet, &parsed.lists[i]) || ssh_wire_names(parsed.lists[i]))
            return -1;
    if (packet.n != KEXINIT_TAIL || packet.p[0] > 1 || be32(packet.p + 1))
        return -1;
    parsed.follows = packet.p[0];
    *out = parsed;
    return 0;
}

int ssh_kex_negotiate(struct ssh_kex_choice *out, const struct ssh_kexinit *client)
{
    const struct ssh_slice *lists = client->lists;
    int method = choose(lists[SSH_LIST_KEX], kex_names);
    int host = choose(lists[SSH_LIST_HOSTKEY], host_names);
    if (method < 0 || method > SSH_KEX_CURVE25519_ALIAS || host < 0 ||
        choose(lists[SSH_LIST_CIPHER_C2S], cipher_name) < 0 ||
        choose(lists[SSH_LIST_CIPHER_S2C], cipher_name) < 0 ||
        choose(lists[SSH_LIST_COMPRESSION_C2S], "none") < 0 ||
        choose(lists[SSH_LIST_COMPRESSION_S2C], "none") < 0)
        return -1;
    struct ssh_slice ck = lists[SSH_LIST_KEX], ch = lists[SSH_LIST_HOSTKEY];
    *out = (struct ssh_kex_choice){
        .method = (enum ssh_kex_method)method,
        .hostkey = (enum crypto_ssh_algorithm)host,
        .strict = name_index(ck, text("kex-strict-c-v00@openssh.com")) >= 0,
        .ext_info = name_index(ck, text("ext-info-c")) >= 0,
        .discard_guess = client->follows &&
            (name_index(text(kex_names), next_name(&ck)) != method ||
             name_index(text(host_names), next_name(&ch)) != host),
    };
    return 0;
}

int ssh_kex_accept(struct ssh_kex_choice *s, uint8_t message)
{
    if (s->stage > SSH_KEX_AWAIT_NEWKEYS)
        return -1;
    if (!s->strict && (message == SSH_MSG_IGNORE || message == SSH_MSG_DEBUG))
        return 0;
    if (s->discard_guess && message >= SSH_KEX_METHOD_FIRST && message <= SSH_KEX_METHOD_LAST) {
        s->discard_guess = 0;
        return 1;
    }
    if (message == (s->stage != SSH_KEX_AWAIT_INIT ? SSH_MSG_NEWKEYS : SSH_MSG_KEX_ECDH_INIT)) {
        s->stage++;
        return 0;
    }
    s->stage = SSH_KEX_FAILED;
    return -1;
}

static void hash_string(crypto_sha256_ctx *h, struct ssh_slice value)
{
    uint8_t length[4];
    put_be32(length, (uint32_t)value.n);
    crypto_sha256_update(h, length, 4);
    crypto_sha256_update(h, value.p, value.n);
}

static int encoded_secret(uint8_t out[SECRET_MAX], const struct ssh_kex_hash_input *input)
{
    struct ssh_slice secret = input->fields[SSH_HASH_SECRET];
    if ((unsigned)input->method > SSH_KEX_CURVE25519_ALIAS || secret.n != 32)
        return -1;
    struct ssh_writer w = {out, 0, SECRET_MAX};
    if (input->method == SSH_KEX_MLKEM)
        ssh_wire_put_string(&w, secret);
    else
        ssh_wire_put_mpint(&w, secret);
    return (int)w.n;
}

int ssh_kex_hash_start(crypto_sha256_ctx *ctx, const struct ssh_kex_hash_input *input)
{
    if (input->fields[SSH_HASH_V_C].n > VERSION_MAX || input->fields[SSH_HASH_V_S].n > VERSION_MAX)
        return -1;
    crypto_sha256_init(ctx);
    for (size_t i = SSH_HASH_V_C; i <= SSH_HASH_K_S; i++) {
        if (input->fields[i].n > SSH_PACKET_MAX)
            return -1;
        hash_string(ctx, input->fields[i]);
    }
    return 0;
}
int ssh_kex_hash_finish(uint8_t hash[32], crypto_sha256_ctx *ctx,
                        const struct ssh_kex_hash_input *input)
{
    uint8_t secret[SECRET_MAX];
    int n = encoded_secret(secret, input);
    int mlkem = input->method == SSH_KEX_MLKEM;
    if (n < 0 ||
        input->fields[SSH_HASH_Q_C].n != (mlkem ? SSH_KEX_MLKEM_INIT : SSH_KEX_X25519_SIZE) ||
        input->fields[SSH_HASH_Q_S].n != (mlkem ? SSH_KEX_MLKEM_REPLY : SSH_KEX_X25519_SIZE))
        return -1;
    hash_string(ctx, input->fields[SSH_HASH_Q_C]);
    hash_string(ctx, input->fields[SSH_HASH_Q_S]);
    crypto_sha256_update(ctx, secret, (size_t)n);
    crypto_sha256_final(ctx, hash);
    crypto_wipe(secret, sizeof secret);
    return 0;
}

int ssh_kex_derive(uint8_t *out, size_t n, const struct ssh_kex_hash_input *input,
                   const uint8_t hash[32], const uint8_t session_id[32], uint8_t letter)
{
    uint8_t secret[SECRET_MAX], digest[32];
    int sn = encoded_secret(secret, input);
    if (sn < 0 || n > 64 || letter < 'A' || letter > 'F')
        return -1;
    size_t used = 0;
    while (used < n) {
        crypto_sha256_ctx h;
        crypto_sha256_init(&h);
        crypto_sha256_update(&h, secret, (size_t)sn);
        crypto_sha256_update(&h, hash, 32);
        if (!used) {
            crypto_sha256_update(&h, &letter, 1);
            crypto_sha256_update(&h, session_id, 32);
        } else
            crypto_sha256_update(&h, out, used);
        crypto_sha256_final(&h, digest);
        size_t take = n - used < 32 ? n - used : 32;
        memcpy(out + used, digest, take);
        used += take;
    }
    crypto_wipe(secret, sizeof secret);
    crypto_wipe(digest, sizeof digest);
    return 0;
}
