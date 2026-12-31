/* The server side of a DERP connection, played by a test over a loopback listener: accept
 * the client's dial and its upgrade request, and write the server's first frames. */
#ifndef SUBSCALE_TEST_DERP_SERVER_FIXTURE_H
#define SUBSCALE_TEST_DERP_SERVER_FIXTURE_H
#include "../support/check.h"
#include "../support/loop_drive.h"
#include "base/bytes.h"
#include "base/key.h"
#include "base/loop.h"
#include "base/sock.h"
#include "crypto/crypto.h"
#include "proto/derp.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* How long the test server waits on the test clock for each step of the client. */
enum {
    DERP_SERVER_STEP_MS = 2000
};
/* The client's dial accepted on listener, with Nagle off so each server write goes at once. */
static inline int derp_server_accept(int listener)
{
    union sockaddr_inet peer;
    int fd;
    for (uint64_t start = loop_now(); (fd = sock_tcp_accept(listener, &peer)) < 0; loop_drive(1))
        CHECK(loop_now() - start < DERP_SERVER_STEP_MS);
    return fd;
}
/* Accept the client's dial on listener, then read its whole upgrade request into request. */
static inline int derp_server_accept_upgrade(int listener, char *request, size_t cap)
{
    int fd = derp_server_accept(listener);
    size_t got = 0;
    while (got < cap - 1 && (got < 4 || memcmp(request + got - 4, "\r\n\r\n", 4))) {
        size_t n = loop_drive_recv(fd, request + got, 1);
        CHECK_INT(n, 1);
        got += n;
    }
    request[got] = 0;
    return fd;
}
/* A frame's header at out: its type and payload length. Returns where the payload goes. */
static inline uint8_t *derp_server_frame(uint8_t *out, enum derp_frame_type type, uint32_t len)
{
    out[0] = (uint8_t)type;
    put_be32(out + 1, len);
    return out + DERP_FRAME_HEADER;
}
/* A server's first two frames into out: ServerKey, then ServerInfo sealed to client's key.
 * Returns their length. */
static inline size_t derp_server_hello(uint8_t out[128], const struct node_private *client)
{
    static const uint8_t server_priv[DERP_KEY_SIZE] = {2};
    static const uint8_t magic[DERP_MAGIC_SIZE] = {'D', 'E', 'R', 'P', 0xf0, 0x9f, 0x94, 0x91};
    static const char info[] = "{}";
    uint8_t client_pub[DERP_KEY_SIZE], shared[32];
    uint8_t *key = derp_server_frame(out, DERP_SERVER_KEY, DERP_SERVER_KEY_SIZE);
    memcpy(key, magic, sizeof magic);
    crypto_x25519_base(key + DERP_MAGIC_SIZE, server_priv);
    crypto_x25519_base(client_pub, client->b);
    CHECK(!crypto_box_beforenm(shared, client_pub, server_priv));
    uint8_t *nonce = derp_server_frame(key + DERP_SERVER_KEY_SIZE, DERP_SERVER_INFO,
                                       DERP_BOX_OVERHEAD + sizeof info - 1);
    memset(nonce, 7, DERP_NONCE_SIZE);
    uint8_t *sealed = nonce + DERP_NONCE_SIZE;
    crypto_box_seal_afternm(sealed, (const uint8_t *)info, sizeof info - 1, nonce, shared);
    return (size_t)(sealed + DERP_BOX_TAG_SIZE + sizeof info - 1 - out);
}
#define DERP_SERVER_SWITCHING "HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\n\r\n"
enum {
    DERP_SERVER_REPLY_MAX = sizeof DERP_SERVER_SWITCHING - 1 + 128,
    /* Where the ServerKey frame ends in derp_server_upgrade_reply's output. */
    DERP_SERVER_KEY_END =
        sizeof DERP_SERVER_SWITCHING - 1 + DERP_FRAME_HEADER + DERP_SERVER_KEY_SIZE
};
/* The upgrade's 101 reply, then derp_server_hello's frames, into out. Returns their length. */
static inline size_t derp_server_upgrade_reply(uint8_t out[DERP_SERVER_REPLY_MAX],
                                               const struct node_private *client)
{
    size_t n = sizeof DERP_SERVER_SWITCHING - 1;
    memcpy(out, DERP_SERVER_SWITCHING, n);
    return n + derp_server_hello(out + n, client);
}
#endif
