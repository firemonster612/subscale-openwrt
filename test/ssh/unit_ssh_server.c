/* Mutation fuzz SSH's pre-auth dispatcher and real stream framing with a replayable seed.
 * The dispatcher fuzz puts each connection straight into a key exchange or authentication
 * stage, which only a client's exchange up to that stage would otherwise reach. */
#define _GNU_SOURCE
#include "../support/loop_drive.h"
#include "../support/scratch.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "crypto/crypto.h"
#include "proto/ssh_kex.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_hostkey.h"
#include "ssh/ssh_internal.h"
#include "ssh_fixture.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static uint32_t seed = 0x53534835;
static uint32_t next(void)
{
    seed ^= seed << 13;
    seed ^= seed >> 17;
    seed ^= seed << 5;
    return seed;
}
static void streams(void)
{
    static uint8_t bytes[SSH_FRAME_MAX];
    const struct netaddr ip = {.family = AF_INET, .ip = {100, 64, 0, 1}, .port = 22};
    for (unsigned i = 0; i < 1000; i++) {
        int fd[2];
        CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fd));
        size_t n = next() % sizeof bytes;
        for (size_t j = 0; j < n; j++)
            bytes[j] = (uint8_t)next();
        if (i % 2 && n > 24)
            memcpy(bytes, "SSH-2.0-fuzz\r\n", 14);
        if (i % 3 && n > 24)
            put_be32(bytes + 14, next() % (SSH_PACKET_MAX + 1));
        CHECK(send(fd[1], bytes, n, MSG_NOSIGNAL) == (ssize_t)n);
        CHECK(!shutdown(fd[1], SHUT_WR));
        CHECK(!conn_adopt(ssh_conn_accept(&ip, &ip), fd[0]));
        loop_drive(1);
        ssh_conn_close_all();
        close(fd[1]);
    }
}
static void packets(void)
{
    static struct ssh_conn c;
    static uint8_t input[SSH_PACKET_MAX];
    const uint8_t messages[] = {1, 2, 4, 5, 7, 20, 21, 30, 50, 192};
    for (unsigned i = 0; i < 10000; i++) {
        ssh_conn_reset(&c, &ssh_test_peer, &ssh_test_self);
        size_t n = next() % sizeof input;
        for (size_t j = 0; j < n; j++)
            input[j] = (uint8_t)next();
        input[0] = messages[next() % sizeof messages];
        c.phase = (enum ssh_phase)(SSH_KEXINIT + next() % 4);
        c.established = c.phase == SSH_READY;
        c.auth = i % 2 ? SSH_AUTH_REQUESTS : SSH_AUTH_SERVICE;
        memcpy(c.version, "SSH-2.0-fuzz", 13);
        crypto_sha256_init(&c.exchange);
        c.kex.method = SSH_KEX_CURVE25519;
        if (i % 8 == 0) {
            c.phase = SSH_KEXINIT;
            c.in.seq = c.out.seq = 1;
            int built = ssh_kex_build(input, sizeof input, c.cookie);
            CHECK(built > 0);
            n = (size_t)built;
            for (unsigned j = 0; j < i % 4; j++)
                input[next() % n] ^= (uint8_t)next();
        } else if (i % 8 == 1) {
            c.phase = SSH_ECDH;
            input[0] = 30;
            put_be32(input + 1, 32);
            n = 37;
        }
        int result = ssh_transport_packet(&c, (struct ssh_slice){input, n});
        CHECK(result == 0 || result == -1);
        CHECK(c.tx_n <= sizeof c.io.tx && c.tx_sent <= c.tx_n);
        CHECK(c.auth != SSH_AUTH_DONE);
    }
}
/* The largest ping a packet holds is answered with a pong that fills the output queue; a
 * gigabyte read (set directly) then starts a key exchange on the next packet. */
static void maximum_ping(void)
{
    static struct ssh_conn c;
    static struct ssh_test_client k;
    static uint8_t ping[34995];
    ssh_test_ready(&c, &k);
    ping[0] = SSH_MSG_PING;
    put_be32(ping + 1, 34990);
    memset(ping + 5, 0xa5, 34990);
    CHECK(!ssh_transport_packet(&c, (struct ssh_slice){ping, sizeof ping}));
    struct ssh_slice pong = ssh_test_expect(&c, &k, SSH_MSG_PONG);
    CHECK(k.n == SSH_FRAME_MAX && pong.n == 34995 && pong.p[34994] == 0xa5);
    c.read_bytes = UINT64_C(1) << 30;
    CHECK(!ssh_transport_packet(&c, (struct ssh_slice){(const uint8_t[]){SSH_MSG_IGNORE}, 1}));
    ssh_test_expect(&c, &k, SSH_MSG_KEXINIT);
}
int main(void)
{
    char dir[256];
    scratch_dir(dir, sizeof dir, "ssh-fuzz");
    ssh_hostkey_init(dir, "mem:");
    uint8_t pub[SSH_HOSTKEY_BLOB_MAX];
    CHECK(ssh_hostkey_public(pub, sizeof pub, CRYPTO_SSH_ED25519) > 0);
    CHECK(!loop_init());
    fd_printf(1, "SSH pre-auth mutation seed=%08x\n", seed);
    maximum_ping();
    packets();
    streams();
    fd_printf(1, "size struct ssh_conn: %zu bytes\n", sizeof(struct ssh_conn));
    return 0;
}
