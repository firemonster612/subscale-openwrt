/* Exercise conn streams over an in-memory IP packets, without kernel TCP. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/loop_drive.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "conn/conn_internal.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/tcp.h"
#include "netstack/netstack.h"
#include "netstack/netstack_conn.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static struct conn client, server;
static uint8_t packet[TAILCFG_MTU], arena[4096];
static struct netmap map;
static struct loop_timer pump;
static struct {
    uint16_t len;
    uint8_t data[TAILCFG_MTU];
} packets[64];
static unsigned head, tail, accepted, connected, eof, blocked, sent, received, wakes;
static int reject, bulk, pause_read;
enum {
    BULK_BYTES = 1024 * 1024
};
static void deliver(struct loop_timer *t)
{
    (void)t;
    for (unsigned batch = 0; head != tail && batch < 64; batch++) {
        unsigned i = head++ % 64;
        netstack_input(packets[i].data, packets[i].len);
    }
    if (head != tail)
        loop_timer_set(&pump, 0);
}
static void output(size_t n)
{
    CHECK(tail - head < 64 && n <= TAILCFG_MTU);
    unsigned i = tail++ % 64;
    memcpy(packets[i].data, packet, n);
    packets[i].len = (uint16_t)n;
    loop_timer_set(&pump, 0);
}
static int is_peer(const struct netaddr *addr)
{
    (void)addr;
    return 1;
}
static void configure(const char *address, unsigned bits)
{
    char json[160];
    fmt(json, sizeof json, "{\"Node\":{\"ID\":1,\"Addresses\":[\"%s/%u\"]}}", address, bits);
    netmap_apply(&map, json, strlen(json));
    CHECK(!netstack_reconfig(&map));
}
static void server_ready(struct conn *c, unsigned events)
{
    if (events & CONN_WAKE)
        wakes++;
    if (pause_read)
        return;
    CHECK(!netstack_reconfig(&map));
    char buf[777];
    ssize_t n;
    while ((n = conn_read(c, buf, sizeof buf)) > 0) {
        for (ssize_t i = 0; i < n; i++)
            CHECK(buf[i] == 'x');
        received += (unsigned)n;
    }
    CHECK(!n || errno == EAGAIN);
    if (!n && eof < accepted) {
        CHECK(received == (bulk ? BULK_BYTES : 4));
        eof++;
        CHECK(conn_write(c, "pong", 4) == 4);
        conn_shutdown(c);
    }
}
static struct conn *accept_conn(struct conn_listener *l, const struct netaddr *peer)
{
    CHECK(peer->family == l->addr.family && peer->port);
    if (reject)
        return reject == 2 ? CONN_REFUSE : NULL;
    accepted++;
    server.ready = server_ready;
    return &server;
}
static void client_ready(struct conn *c, unsigned events)
{
    if (events & CONN_OUT) {
        connected++;
        static char data[2048];
        memset(data, 'x', sizeof data);
        while (sent < (bulk ? BULK_BYTES : 4)) {
            unsigned left = (bulk ? BULK_BYTES : 4) - sent;
            ssize_t n = conn_write(c, data, left < sizeof data ? left : sizeof data);
            if (n < 0) {
                CHECK(errno == EAGAIN);
                blocked++;
                return;
            }
            CHECK(n > 0);
            sent += (unsigned)n;
        }
        conn_shutdown(c);
        CHECK(conn_write(c, "x", 1) < 0 && errno == EPIPE);
    }
    if (events & (CONN_IN | CONN_HUP)) {
        char reply[4];
        ssize_t n = conn_read(c, reply, sizeof reply);
        if (n > 0)
            CHECK(n == 4 && !memcmp(reply, "pong", 4));
        else
            CHECK(!n || errno == EAGAIN);
        if (n >= 0) {
            if (n > 0)
                CHECK(!conn_read(c, reply, sizeof reply));
            loop_stop();
        }
    }
}
static void ignored(struct conn *c, unsigned events)
{
    (void)c;
    (void)events;
}
static void time_wait_expires(struct conn_listener *l)
{
    conn_close(&server);
    loop_drive(1); /* Finish the exchange before advancing past TIME_WAIT. */
    CHECK(tcp_tw_pcbs);
    loop_drive(2 * TCP_MSL + 2 * TCP_SLOW_INTERVAL);
    CHECK(!tcp_tw_pcbs);
    struct conn next = {.ready = ignored};
    CHECK(!conn_dial(&next, &l->addr));
    loop_drive(5);
    conn_close(&client);
    received = 0;
    CHECK(conn_write(&next, "xxxx", 4) == 4);
    conn_shutdown(&next);
    char reply[8];
    size_t got = 0;
    ssize_t n = -1;
    for (unsigned pass = 0; pass < 2000 && n; pass++) {
        loop_drive(1);
        n = conn_read(&next, reply + got, sizeof reply - got);
        CHECK(n >= 0 || errno == EAGAIN);
        got += n > 0 ? (size_t)n : 0;
    }
    CHECK(!n && got == 4 && !memcmp(reply, "pong", 4));
    conn_close(&next);
    conn_close(&server);
}
static void exchange(const char *address, unsigned bits)
{
    configure(address, bits);
    struct conn_listener l = {.accept = accept_conn};
    CHECK(!netaddr_parse(&l.addr, address));
    CHECK(!conn_listen(&l) && l.addr.port);
    CHECK(!conn_unfiltered(&l.addr));
    l.unfiltered = 1;
    CHECK(conn_unfiltered(&l.addr));
    struct packet q = {.dst = l.addr, .proto = PROTO_TCP};
    CHECK(netstack_wants(&q));
    client.ready = client_ready;
    unsigned previous = accepted;
    sent = received = 0;
    CHECK(!conn_dial(&client, &l.addr));
    CHECK(conn_dial(&client, &l.addr) < 0 && errno == EALREADY);
    CHECK(accepted == previous);
    loop_drive_run(5000);
    CHECK(accepted == previous + 1 && eof == accepted);
    if (!bulk && bits == 32)
        time_wait_expires(&l);
    conn_close(&client);
    conn_close(&server);
    conn_unlisten(&l);
    CHECK(!conn_unfiltered(&l.addr));
    loop_drive(5);
}
static void failed(struct conn *c, unsigned events)
{
    if (!(events & CONN_HUP))
        return;
    CHECK(c->err == ECONNRESET || c->err == ECONNREFUSED);
    char buf;
    CHECK(conn_read(c, &buf, 1) < 0 && (errno == ECONNRESET || errno == ECONNREFUSED));
    CHECK(conn_write(c, &buf, 1) < 0);
    conn_close(c);
    loop_stop();
}
/* CONN_REFUSE ends the stream with a FIN: the client reads EOF, not a reset. */
static void closed(struct conn *c, unsigned events)
{
    if (!(events & (CONN_IN | CONN_HUP)))
        return;
    char buf;
    ssize_t n = conn_read(c, &buf, 1);
    if (n < 0 && errno == EAGAIN)
        return;
    CHECK(!n);
    conn_close(c);
    loop_stop();
}
static void refusal(void)
{
    struct conn_listener l = {.accept = accept_conn};
    CHECK(!netaddr_parse(&l.addr, "100.64.0.1"));
    CHECK(!conn_listen(&l));
    reject = 1;
    client.ready = failed;
    for (unsigned i = 0; i < 2; i++) {
        CHECK(!conn_dial(&client, &l.addr));
        loop_drive_run(5000);
        conn_unlisten(&l);
    }
    CHECK(!conn_listen(&l));
    reject = 2;
    client.ready = closed;
    CHECK(!conn_dial(&client, &l.addr));
    loop_drive_run(5000);
    conn_unlisten(&l);
    reject = 0;
}
/* A paused listener leaves SYNs unanswered; once resumed it accepts the resent one. */
static void paused(void)
{
    struct conn_listener l = {.accept = accept_conn};
    CHECK(!netaddr_parse(&l.addr, "100.64.0.1"));
    CHECK(!conn_listen(&l));
    conn_pause(&l);
    client.ready = client_ready;
    unsigned previous = accepted;
    sent = received = 0;
    CHECK(!conn_dial(&client, &l.addr));
    loop_drive(20);
    CHECK(accepted == previous);
    conn_resume(&l);
    /* lwIP resends the SYN after its first 3 s RTO. */
    loop_drive_run(5000);
    CHECK(accepted == previous + 1 && eof == accepted);
    conn_close(&client);
    conn_close(&server);
    conn_unlisten(&l);
    loop_drive(5);
}
static void caps(void)
{
    struct conn_listener listeners[CONN_LISTENERS + 1] = {0};
    for (unsigned i = 0; i <= CONN_LISTENERS; i++) {
        listeners[i].accept = accept_conn;
        CHECK(!netaddr_parse(&listeners[i].addr, "100.64.0.1"));
        if (i < CONN_LISTENERS)
            CHECK(!conn_listen(&listeners[i]));
        else
            CHECK(conn_listen(&listeners[i]) < 0 && errno == ENOSPC);
    }
    struct conn streams[NETSTACK_CONNECTIONS + 1] = {0};
    struct netaddr dst;
    CHECK(!netaddr_parse(&dst, "100.64.0.2"));
    dst.port = 12345;
    /* Suppress delivery while the bounded set of dials is filled. */
    for (unsigned i = 0; i <= NETSTACK_CONNECTIONS; i++) {
        streams[i].ready = failed;
        if (i < NETSTACK_CONNECTIONS)
            CHECK(!conn_dial(&streams[i], &dst));
        else
            CHECK(conn_dial(&streams[i], &dst) < 0 && errno == ENOSPC);
        head = tail;
    }
    for (unsigned i = 0; i <= NETSTACK_CONNECTIONS; i++)
        conn_close(&streams[i]);
    head = tail;
    for (unsigned i = 0; i <= CONN_LISTENERS; i++)
        conn_unlisten(&listeners[i]);
}
static void dns_quota(void)
{
    struct conn dns[CONN_DNS_LWIP_CONNECTIONS] = {0};
    struct conn extra = {.ready = ignored, .dns = 1};
    struct netaddr dst;
    CHECK(!netaddr_parse_port(&dst, "100.64.0.2:53"));
    dns[0] = (struct conn){.ready = ignored, .dns = 1};
    CHECK(!conn_dial(&dns[0], &dst));
    for (unsigned i = 1; i < CONN_DNS_LWIP_CONNECTIONS; i++) {
        dns[i] = (struct conn){.ready = ignored, .dns = 1};
        CHECK(!conn_dial_udp(&dns[i], &dst));
    }
    CHECK(conn_dial_udp(&extra, &dst) < 0 && errno == ENOSPC);
    CHECK(conn_dial(&extra, &dst) < 0 && errno == ENOSPC);
    struct conn user = {.ready = ignored};
    CHECK(!conn_dial_udp(&user, &dst));
    conn_close(&user);
    conn_close(&dns[0]);
    CHECK(!conn_dial_udp(&extra, &dst));
    conn_close(&extra);
    for (unsigned i = 1; i < CONN_DNS_LWIP_CONNECTIONS; i++)
        conn_close(&dns[i]);
    head = tail;
}
static void unexpected_end(struct conn_splice *s)
{
    (void)s;
    CHECK(0);
}
static void oversized_datagram(void)
{
    struct netaddr dst;
    CHECK(!netaddr_parse_port(&dst, "100.64.0.2:53"));
    struct conn_splice relay = {.side = {{.ready = ignored}, {.ready = ignored}}};
    int fds[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fds));
    CHECK(!conn_adopt(&relay.side[0], fds[0]));
    CHECK(!conn_dial_udp(&relay.side[1], &dst));
    conn_splice(&relay, unexpected_end);
    const uint8_t oversized[TAILCFG_MTU] = {0};
    CHECK(write(fds[1], oversized, sizeof oversized) == (ssize_t)sizeof oversized);
    unsigned before = tail;
    loop_drive(5);
    CHECK(tail == before);
    CHECK(write(fds[1], "a", 1) == 1);
    loop_drive(5);
    CHECK(tail == before + 1);
    conn_close(&relay.side[0]);
    conn_close(&relay.side[1]);
    close(fds[1]);
}
static void resume(struct loop_timer *t)
{
    (void)t;
    CHECK(blocked && sent < BULK_BYTES);
    CHECK(!netstack_reconfig(&map));
    const char *updates[] = {
        "\"100.64.0.1/32\",\"fd7a:115c:a1e0::1/128\"",
        "\"fd7a:115c:a1e0::1/128\",\"100.64.0.1/32\"",
        "\"100.64.0.99/32\",\"100.64.0.1/32\",\"fd7a:115c:a1e0::1/128\"",
        "\"fd7a:115c:a1e0::1/128\",\"100.64.0.1/32\"",
    };
    for (unsigned i = 0; i < sizeof updates / sizeof updates[0]; i++) {
        char json[192];
        fmt(json, sizeof json, "{\"Node\":{\"ID\":1,\"Addresses\":[%s]}}", updates[i]);
        netmap_apply(&map, json, strlen(json));
        CHECK(!netstack_reconfig(&map));
    }
    pause_read = 0;
    conn_wake(&server);
}
int main(void)
{
    CHECK(!loop_init());
    pump.cb = deliver;
    netstack_init(packet, output);
    netstack_userspace(is_peer);
    netmap_init(&map, arena, sizeof arena);
    conn_init(NULL);
    exchange("100.64.0.1", 32);
    exchange("fd7a:115c:a1e0::1", 128);
    bulk = pause_read = 1;
    struct loop_timer resume_timer = {.cb = resume};
    loop_timer_set(&resume_timer, 100);
    exchange("fd7a:115c:a1e0::1", 128);
    pause_read = 1;
    loop_timer_set(&resume_timer, 100);
    exchange("100.64.0.1", 32);
    CHECK(blocked && connected > accepted && wakes == 2);
    refusal();
    paused();
    caps();
    dns_quota();
    oversized_datagram();
    netstack_close();
    fd_printf(1, "size struct conn: %zu bytes\n", sizeof(struct conn));
    fd_printf(1, "size struct conn_listener: %zu bytes\n", sizeof(struct conn_listener));
    fd_printf(1, "size struct netstack_conn: %zu bytes\n", sizeof(struct netstack_conn));
    fd_printf(1, "size struct tcp_pcb: %zu bytes\n", sizeof(struct tcp_pcb));
    fd_printf(1, "size struct tcp_pcb_listen: %zu bytes\n", sizeof(struct tcp_pcb_listen));
    return 0;
}
