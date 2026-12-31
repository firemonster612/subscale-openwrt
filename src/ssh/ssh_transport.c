/* Negotiate, hash and install SSH transport keys without retaining KEXINIT packets.
 * Protocol behavior follows x/crypto/ssh v0.58.0, BSD-3-Clause. */
#include "base/random.h"
#include "crypto/crypto.h"
#include "crypto/crypto_ssh.h"
#include "proto/ssh_kex.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_hostkey.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_testing.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int ssh_transport_start(struct ssh_conn *c)
{
    struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_KEXINIT);
    random_bytes(c->cookie, sizeof c->cookie);
    int n = ssh_kex_build(w.p, w.cap, c->cookie);
    if (n < 0)
        return -1;
    w.n = (size_t)n;
    c->phase = SSH_KEXINIT;
    return ssh_conn_commit(c, &w);
}
static int kexinit(struct ssh_conn *c, struct ssh_slice packet)
{
    struct ssh_kexinit client;
    if (ssh_kex_parse(&client, packet) || ssh_kex_negotiate(&c->kex, &client))
        return -1;
    if (!c->established && c->kex.strict && (ssh_wire_strict(&c->in) || ssh_wire_strict(&c->out)))
        return -1;
    uint8_t server[SSH_KEXINIT_MAX], host[SSH_HOSTKEY_BLOB_MAX];
    int sn = ssh_kex_build(server, sizeof server, c->cookie);
    int hn = ssh_hostkey_public(host, sizeof host, c->kex.hostkey);
    if (sn < 0 || hn < 0)
        return -1;
    struct ssh_kex_hash_input h = {
        .fields = {{(const uint8_t *)c->version, strlen(c->version)},
                   {(const uint8_t *)SSH_VERSION, sizeof SSH_VERSION - 1},
                   packet,
                   {server, (size_t)sn},
                   {host, (size_t)hn}}};
    c->phase = SSH_ECDH;
    return ssh_kex_hash_start(&c->exchange, &h);
}
static int shared_secret(struct ssh_conn *c, struct ssh_slice client,
                         uint8_t server[SSH_KEX_MLKEM_REPLY], uint8_t secret[64])
{
    size_t kn = c->kex.method == SSH_KEX_MLKEM ? CRYPTO_MLKEM768_PUBLIC : 0;
    if (client.n != kn + 32)
        return -1;
    uint8_t priv[32], dh[32], zero[32] = {0};
    random_bytes(priv, sizeof priv);
    crypto_x25519_base(server + (kn ? CRYPTO_MLKEM768_CIPHER : 0), priv);
    crypto_x25519(dh, priv, client.p + kn);
    crypto_wipe(priv, sizeof priv);
    int ok = !crypto_equal(dh, zero, sizeof dh);
    if (kn) {
        ok = ok && !crypto_kem_encapsulate(server, secret, client.p);
        memcpy(secret + 32, dh, 32);
        crypto_sha256(secret, secret, 64);
    } else
        memcpy(secret, dh, 32);
    crypto_wipe(dh, sizeof dh);
    return ok ? 0 : -1;
}
static int exchange_reply(struct ssh_conn *c, struct ssh_slice client)
{
    uint8_t server[SSH_KEX_MLKEM_REPLY], secret[64], hash[32], host[SSH_HOSTKEY_BLOB_MAX];
    uint8_t sig[SSH_HOSTKEY_BLOB_MAX], key[64];
    if (shared_secret(c, client, server, secret)) {
        crypto_wipe(secret, sizeof secret);
        return -1;
    }
    struct ssh_kex_hash_input h = {.method = c->kex.method};
    h.fields[5] = client;
    h.fields[6] =
        (struct ssh_slice){server, c->kex.method == SSH_KEX_MLKEM ? SSH_KEX_MLKEM_REPLY : 32u};
    h.fields[7] = (struct ssh_slice){secret, 32};
    int ok = !ssh_kex_hash_finish(hash, &c->exchange, &h);
    if (!c->established)
        memcpy(c->session, hash, 32);
    ok = ok && !ssh_kex_derive(c->next_in, 64, &h, hash, c->session, 'C') &&
        !ssh_kex_derive(key, 64, &h, hash, c->session, 'D');
    crypto_wipe(secret, sizeof secret);
    int hn = ssh_hostkey_public(host, sizeof host, c->kex.hostkey);
    int sn = ok ? ssh_hostkey_sign(sig, sizeof sig, c->kex.hostkey, hash) : -1;
    struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_KEX_ECDH_REPLY);
    ok = ok && hn > 0 && sn > 0 && !ssh_wire_put_string(&w, (struct ssh_slice){host, (size_t)hn}) &&
        !ssh_wire_put_string(&w, h.fields[6]) &&
        !ssh_wire_put_string(&w, (struct ssh_slice){sig, (size_t)sn}) && !ssh_conn_commit(c, &w);
    if (ok) {
        w = ssh_conn_writer(c, SSH_MSG_NEWKEYS);
        ok = !ssh_conn_commit(c, &w);
        if (ok) {
            ssh_wire_newkeys(&c->out, key);
            c->write_bytes = 0;
        }
    }
    crypto_wipe(key, sizeof key);
    return ok ? 0 : -1;
}
static int extensions(struct ssh_conn *c)
{
    struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_EXT_INFO);
    if (ssh_wire_put_u32(&w, 2) || ssh_conn_text(&w, "server-sig-algs") ||
        ssh_conn_text(&w, ssh_publickey_algorithms()) || ssh_conn_text(&w, "ping@openssh.com") ||
        ssh_conn_text(&w, "0"))
        return -1;
    return ssh_conn_commit(c, &w);
}
static int exchange_packet(struct ssh_conn *c, struct ssh_slice packet)
{
    /* Strict ordering applies to the initial exchange; x/crypto permits
     * IGNORE and DEBUG during later exchanges even when strict is latched. */
    if (c->established && (packet.p[0] == SSH_MSG_IGNORE || packet.p[0] == SSH_MSG_DEBUG))
        return 0;
    int accept = ssh_kex_accept(&c->kex, packet.p[0]);
    if (accept)
        return accept > 0 ? 0 : -1;
    if (packet.p[0] == SSH_MSG_IGNORE || packet.p[0] == SSH_MSG_DEBUG)
        return 0;
    if (c->phase == SSH_ECDH) {
        struct ssh_slice body = {packet.p + 1, packet.n - 1}, client;
        if (ssh_wire_string(&body, &client) || body.n || exchange_reply(c, client))
            return -1;
        c->phase = SSH_NEWKEYS;
        return !c->established && c->kex.ext_info ? extensions(c) : 0;
    }
    if (packet.n != 1)
        return -1;
    ssh_wire_newkeys(&c->in, c->next_in);
    crypto_wipe(c->next_in, sizeof c->next_in);
    c->read_bytes = 0;
    c->established = 1;
    c->phase = SSH_READY;
    return 0;
}
static int dispatch(struct ssh_conn *c, struct ssh_slice packet)
{
    if (!packet.n || packet.p[0] == SSH_MSG_DISCONNECT)
        return -1;
    uint8_t message = packet.p[0];
    if (c->phase == SSH_READY && message == SSH_MSG_KEXINIT && ssh_transport_start(c))
        return -1;
    if (c->phase == SSH_KEXINIT && message == SSH_MSG_KEXINIT)
        return kexinit(c, packet);
    if (c->phase == SSH_ECDH || c->phase == SSH_NEWKEYS)
        return exchange_packet(c, packet);
    if (!c->established)
        return message == SSH_MSG_IGNORE || message == SSH_MSG_DEBUG ? 0 : -1;
    if (message == SSH_MSG_IGNORE || message == SSH_MSG_DEBUG)
        return 0;
    if (message == SSH_MSG_PING) {
        struct ssh_slice body = {packet.p + 1, packet.n - 1}, data;
        struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_PONG);
        if (ssh_wire_string(&body, &data) || body.n || ssh_wire_put_string(&w, data))
            return -1;
        return ssh_conn_commit(c, &w);
    }
    return ssh_auth_packet(c, packet);
}
void ssh_test_keyed(struct ssh_conn *c, const uint8_t key[64])
{
    ssh_wire_newkeys(&c->in, key);
    ssh_wire_newkeys(&c->out, key);
    c->established = 1;
    c->phase = SSH_READY;
}
int ssh_transport_rekey(struct ssh_conn *c)
{
    if (!c->dispatching && !c->closing && c->phase == SSH_READY &&
        sizeof c->io.tx - c->tx_n >= SSH_KEXINIT_MAX + SSH_PACKET_OVERHEAD + 5 &&
        (c->read_bytes >= (UINT64_C(1) << 30) || c->write_bytes >= (UINT64_C(1) << 30) ||
         c->in.packets >= (UINT64_C(1) << 31) || c->out.packets >= (UINT64_C(1) << 31)))
        return ssh_transport_start(c);
    return 0;
}
int ssh_transport_packet(struct ssh_conn *c, struct ssh_slice packet)
{
    c->dispatching = 1;
    int result = dispatch(c, packet);
    c->dispatching = 0;
    return result ? result : ssh_transport_rekey(c);
}
