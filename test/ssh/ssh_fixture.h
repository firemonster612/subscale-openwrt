/* An SSH connection brought to a named stage the way a client brings it there: reset as
 * accept starts it, keyed as a finished first key exchange leaves it, then authenticated and given a session channel by the client's own packets. The test reads
 * what the server sends as the client does, through struct ssh_test_client. Tests start
 * from these instead of setting the connection's fields. */
#ifndef SUBSCALE_TEST_SSH_FIXTURE_H
#define SUBSCALE_TEST_SSH_FIXTURE_H
#include "../netmap/netmap_fixture.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_server.h"
#include "ssh/ssh_session_internal.h"
#include "ssh/ssh_testing.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* The peer 100.64.0.2:1234 connecting to self 100.64.0.1:22. */
static const struct netaddr ssh_test_peer = {
    .family = AF_INET, .ip = {100, 64, 0, 2}, .port = 1234};
static const struct netaddr ssh_test_self = {.family = AF_INET, .ip = {100, 64, 0, 1}, .port = 22};

/* The client's end: the server's packets as it opens them, taken from the connection and
 * not yet read. */
struct ssh_test_client {
    struct ssh_wire in;
    size_t n, at;
    uint8_t sent[SSH_FRAME_MAX];
};

/* The next packet the server sent, opened as the client: its payload, valid until the
 * server sends more, or empty when it has sent nothing more. */
static inline struct ssh_slice ssh_test_receive(struct ssh_conn *c, struct ssh_test_client *k)
{
    if (k->at == k->n) {
        k->at = 0;
        k->n = ssh_test_take_sent(c, k->sent, sizeof k->sent);
        if (!k->n)
            return (struct ssh_slice){0};
    }
    int n = ssh_wire_size(&k->in, k->sent + k->at);
    CHECK(n > 0 && k->at + (size_t)n <= k->n);
    struct ssh_slice payload;
    CHECK(!ssh_wire_open(&k->in, k->sent + k->at, (size_t)n, &payload));
    k->at += (size_t)n;
    return payload;
}
/* Reads everything the server has sent, as a client that ignores it. */
static inline void ssh_test_drain(struct ssh_conn *c, struct ssh_test_client *k)
{
    while (ssh_test_receive(c, k).n)
        ;
}
/* The next packet the server sent, which must be a message. */
static inline struct ssh_slice ssh_test_expect(struct ssh_conn *c, struct ssh_test_client *k,
                                               enum ssh_msg message)
{
    struct ssh_slice p = ssh_test_receive(c, k);
    CHECK(p.n && p.p[0] == message);
    return p;
}

/* Both directions' key once the first exchange is done, as ssh_test_keyed installs it. */
static const uint8_t ssh_test_key[64];
/* A connection from ssh_test_peer after its first key exchange, with k as the client:
 * nothing is left to read. The exchange itself is not run. */
static inline void ssh_test_ready(struct ssh_conn *c, struct ssh_test_client *k)
{
    *k = (struct ssh_test_client){0};
    ssh_conn_reset(c, &ssh_test_peer, &ssh_test_self);
    ssh_test_keyed(c, ssh_test_key);
    ssh_wire_newkeys(&k->in, ssh_test_key);
}
/* Deliver one client packet, message then the fields in body, to the transport. */
static inline int ssh_test_packet(struct ssh_conn *c, enum ssh_msg message,
                                  const struct ssh_writer *body)
{
    uint8_t packet[1024];
    CHECK(body->n < sizeof packet);
    packet[0] = (uint8_t)message;
    for (size_t i = 0; i < body->n; i++)
        packet[i + 1] = body->p[i];
    return ssh_transport_packet(c, (struct ssh_slice){packet, body->n + 1});
}
/* A ready connection authenticated as user with the "none" method, its replies read. The
 * installed SSH policy must accept user. */
static inline void ssh_test_authed(struct ssh_conn *c, struct ssh_test_client *k, const char *user)
{
    ssh_test_ready(c, k);
    uint8_t data[512];
    struct ssh_writer w = {data, 0, sizeof data};
    CHECK(!ssh_conn_text(&w, "ssh-userauth"));
    CHECK(!ssh_test_packet(c, SSH_MSG_SERVICE_REQUEST, &w));
    ssh_test_expect(c, k, SSH_MSG_SERVICE_ACCEPT);
    w.n = 0;
    CHECK(!ssh_conn_text(&w, user) && !ssh_conn_text(&w, "ssh-connection") &&
          !ssh_conn_text(&w, "none"));
    CHECK(!ssh_test_packet(c, SSH_MSG_USERAUTH_REQUEST, &w));
    struct ssh_slice p;
    while ((p = ssh_test_receive(c, k)).n && p.p[0] == SSH_MSG_USERAUTH_BANNER)
        ;
    CHECK(p.n && p.p[0] == SSH_MSG_USERAUTH_SUCCESS);
    ssh_test_drain(c, k);
}
/* A session channel the client opened as channel 7 with its window and packet size, its
 * confirmation read: the server's channel it names. The packet goes to the channel layer,
 * which authentication would hand it to. */
static inline struct ssh_chan *ssh_test_channel(struct ssh_conn *c, struct ssh_test_client *k,
                                                uint32_t window, uint32_t packet)
{
    uint8_t data[64];
    struct ssh_writer w = {data, 0, sizeof data};
    CHECK(!ssh_conn_text(&w, "session") && !ssh_wire_put_u32(&w, 7) &&
          !ssh_wire_put_u32(&w, window) && !ssh_wire_put_u32(&w, packet));
    CHECK(!ssh_chan_packet(c, SSH_MSG_CHANNEL_OPEN, (struct ssh_slice){data, w.n}));
    struct ssh_slice body = ssh_test_expect(c, k, SSH_MSG_CHANNEL_OPEN_CONFIRMATION);
    body.p++;
    body.n--;
    uint32_t recipient, id;
    CHECK(!ssh_wire_u32(&body, &recipient) && recipient == 7 && !ssh_wire_u32(&body, &id));
    CHECK(id < SSH_SESSIONS);
    return &c->channels[id];
}
/* Serve SSH under a netmap that has the peer ssh_test_peer and one SSH policy rule for
 * any principal; rule holds its other members ("sshUsers" and "action"). */
static inline void ssh_test_policy(const char *rule)
{
    static struct netmap map;
    static uint8_t arena[16384];
    char json[1024];
    size_t n = fmt(json, sizeof json,
                   "{\"Node\":{\"ID\":1,\"CapMap\":{\"ssh-behavior-v1\":[]}},"
                   "\"Peers\":[{\"ID\":2,\"StableID\":\"peer\","
                   "\"Addresses\":[\"100.64.0.2/32\"]}],\"SSHPolicy\":{\"rules\":[{"
                   "\"principals\":[{\"any\":true}],%s}]}}",
                   rule);
    CHECK(n < sizeof json);
    netmap_fixture(&map, arena, sizeof arena, json, n);
    const struct ipn_prefs prefs = {.run_ssh = 1};
    ssh_server_reconfig(&map, &prefs);
}
#endif
