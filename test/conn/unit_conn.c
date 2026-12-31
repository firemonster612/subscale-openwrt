/* Exercise caller-owned streams, half-close, refusal and bounded kernel resources. */
#include "../support/check.h"
#include "../support/loop_drive.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "conn/conn.h"
#include "conn/conn_internal.h"
#include "netstack/netstack.h"
#include <errno.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

enum {
    BULK_BYTES = 8 * 1024 * 1024
};
static struct conn client, server;
static unsigned accepted, eof, sent, received, blocked, output_ready, bulk;
static void server_ready(struct conn *c, unsigned events)
{
    CHECK(events & (CONN_IN | CONN_HUP));
    char buf[2048];
    ssize_t n;
    while ((n = conn_read(c, buf, sizeof buf)) > 0) {
        if (!bulk)
            CHECK(n == 4 && !memcmp(buf, "ping", 4));
        received += (unsigned)n;
    }
    CHECK(n == 0 || errno == EAGAIN);
    if (!n) {
        CHECK(received == (bulk ? BULK_BYTES : 4));
        if (eof == accepted)
            return;
        eof++;
        CHECK(conn_write(c, "pong", 4) == 4);
        conn_shutdown(c);
    }
}
static struct conn *accept_conn(struct conn_listener *l, const struct netaddr *peer)
{
    CHECK(peer->family == l->addr.family && peer->port);
    accepted++;
    server.ready = server_ready;
    return &server;
}
static void client_ready(struct conn *c, unsigned events)
{
    if (events & CONN_OUT) {
        output_ready++;
        if (bulk) {
            static const char buf[2048];
            while (sent < BULK_BYTES) {
                size_t left = BULK_BYTES - sent;
                ssize_t n = conn_write(c, buf, left < sizeof buf ? left : sizeof buf);
                if (n < 0) {
                    CHECK(errno == EAGAIN);
                    blocked++;
                    return;
                }
                CHECK(n > 0);
                sent += (unsigned)n;
            }
        } else
            CHECK(conn_write(c, "ping", 4) == 4);
        conn_shutdown(c);
    }
    if (events & (CONN_IN | CONN_HUP)) {
        static char reply[4];
        static size_t used;
        char buf[8];
        ssize_t n;
        while ((n = conn_read(c, buf, sizeof buf)) > 0) {
            CHECK((size_t)n <= sizeof reply - used);
            memcpy(reply + used, buf, (size_t)n);
            used += (size_t)n;
        }
        CHECK(!n || errno == EAGAIN);
        if (!n) {
            CHECK(used == 4 && !memcmp(reply, "pong", 4));
            used = 0;
            loop_stop();
        }
    }
}
static void exchange(const char *ip)
{
    struct conn_listener l = {.mode = CONN_LISTEN_HOST, .accept = accept_conn};
    CHECK(!netaddr_parse(&l.addr, ip));
    CHECK(!conn_listen(&l) && l.addr.port);
    /* A listener is subject to the packet filter unless it says otherwise. */
    CHECK(!conn_unfiltered(&l.addr));
    conn_unlisten(&l);
    l.unfiltered = 1;
    CHECK(!conn_listen(&l) && conn_unfiltered(&l.addr));
    CHECK(conn_listen(&l) < 0 && errno == EALREADY);
    client.ready = client_ready;
    received = sent = 0;
    unsigned previous = accepted;
    CHECK(!conn_dial(&client, &l.addr));
    CHECK(conn_dial(&client, &l.addr) < 0 && errno == EALREADY);
    loop_drive_run(5000);
    /* Linux epoll can report EOF through both EPOLLRDHUP and EPOLLHUP. */
    server_ready(&server, CONN_HUP);
    CHECK(accepted == previous + 1 && eof == accepted);
    conn_close(&client);
    conn_close(&client);
    conn_close(&server);
    conn_unlisten(&l);
    conn_unlisten(&l);
    CHECK(!conn_unfiltered(&l.addr));
}
static void caps(void)
{
    struct rlimit before;
    CHECK(!getrlimit(RLIMIT_NOFILE, &before));
    CHECK(!setrlimit(RLIMIT_NOFILE, &(struct rlimit){before.rlim_max, before.rlim_max}));
    struct conn_listener listeners[CONN_LISTENERS + 1] = {0};
    for (unsigned i = 0; i <= CONN_LISTENERS; i++) {
        struct conn_listener *l = &listeners[i];
        l->mode = CONN_LISTEN_HOST;
        l->accept = accept_conn;
        CHECK(!netaddr_parse(&l->addr, "127.0.0.1"));
        if (i < CONN_LISTENERS)
            CHECK(!conn_listen(l));
        else
            CHECK(conn_listen(l) < 0 && errno == ENOSPC);
    }
    struct conn streams[CONN_CONNECTIONS + 1] = {0};
    for (unsigned i = 0; i <= CONN_CONNECTIONS; i++) {
        streams[i].ready = client_ready;
        if (i < CONN_CONNECTIONS)
            CHECK(!conn_dial(&streams[i], &listeners[0].addr));
        else
            CHECK(conn_dial(&streams[i], &listeners[0].addr) < 0 && errno == ENOSPC);
    }
    for (unsigned i = 0; i <= CONN_CONNECTIONS; i++)
        conn_close(&streams[i]);
    for (unsigned i = 0; i <= CONN_LISTENERS; i++)
        conn_unlisten(&listeners[i]);
    CHECK(!conn_listen(&listeners[0]));
    conn_unlisten(&listeners[0]);
    CHECK(!setrlimit(RLIMIT_NOFILE, &before));
}
static void listener_sequences(void)
{
    struct conn_listener listeners[CONN_LISTENERS + 1] = {0};
    unsigned active[CONN_LISTENERS + 1] = {0}, count = 0;
    uint32_t seed = 0xb3;
    for (unsigned step = 0; step < 512; step++) {
        seed = seed * 1664525u + 1013904223u;
        unsigned i = (seed >> 8) % (CONN_LISTENERS + 1);
        struct conn_listener *l = &listeners[i];
        for (unsigned j = 0; j <= CONN_LISTENERS; j++) /* the scan bound keeps them all */
            CHECK(!active[j] || conn_unfiltered(&listeners[j].addr));
        if (seed & 1) {
            conn_unlisten(l);
            count -= active[i];
            active[i] = 0;
            continue;
        }
        if (!active[i]) {
            CHECK(!netaddr_parse(&l->addr, "127.0.0.1"));
            l->mode = CONN_LISTEN_HOST;
            l->unfiltered = 1;
            l->accept = accept_conn;
        }
        int rc = conn_listen(l);
        if (active[i] || count == CONN_LISTENERS)
            CHECK(rc < 0 && errno == (active[i] ? EALREADY : ENOSPC));
        else {
            CHECK(!rc && conn_unfiltered(&l->addr));
            active[i] = 1;
            count++;
        }
    }
    for (unsigned i = 0; i <= CONN_LISTENERS; i++)
        conn_unlisten(&listeners[i]);
}
static struct conn *reject(struct conn_listener *l, const struct netaddr *peer)
{
    (void)l;
    (void)peer;
    return NULL;
}
static void failed(struct conn *c, unsigned events)
{
    if (!(events & CONN_HUP))
        return;
    char buf;
    CHECK(conn_read(c, &buf, 1) < 0);
    CHECK(errno == ECONNRESET || errno == ECONNREFUSED);
    CHECK(conn_write(c, "x", 1) < 0);
    conn_close(c);
    loop_stop();
}
static void refusal(void)
{
    struct conn_listener l = {.mode = CONN_LISTEN_HOST, .accept = reject};
    CHECK(!netaddr_parse(&l.addr, "127.0.0.1"));
    CHECK(!conn_listen(&l));
    client.ready = failed;
    CHECK(!conn_dial(&client, &l.addr));
    loop_drive_run(5000);
    conn_unlisten(&l);
    CHECK(!conn_dial(&client, &l.addr));
    loop_drive_run(5000);
    l.mode = CONN_LISTEN_NETSTACK;
    if (UTS_HAS_NETSTACK) {
        CHECK(!conn_listen(&l));
        conn_unlisten(&l);
    } else
        CHECK(conn_listen(&l) < 0 && errno == EOPNOTSUPP);
}
static unsigned wakes;
static void woke(struct conn *c, unsigned events)
{
    CHECK(events == CONN_WAKE);
    wakes++;
    conn_close(c);
    loop_stop();
}
/* A wake runs once however often it is asked, and closing cancels it. */
static void wake(void)
{
    struct conn once = {.ready = woke}, cancelled = {.ready = woke};
    conn_wake(&cancelled);
    conn_wake(&once);
    conn_wake(&once);
    conn_close(&cancelled);
    loop_drive_run(5000);
    CHECK(wakes == 1);
}
static unsigned moved;
static void moved_ready(struct conn *c, unsigned events)
{
    char buf[8];
    CHECK(!moved++ && events == CONN_WAKE);
    CHECK(conn_read(c, buf, sizeof buf) == 4 && !memcmp(buf, "sent", 4));
    CHECK(conn_write(c, "back", 4) == 4);
    conn_close(c);
    loop_stop();
}
/* A moved stream keeps its unread bytes, and its new owner is woken to read them. */
static void move(void)
{
    struct conn from = {0}, to = {.ready = moved_ready};
    int pair[2];
    char buf[8];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair));
    CHECK(!conn_adopt(&from, pair[0]));
    conn_wake(&from);
    CHECK(send(pair[1], "sent", 4, 0) == 4);
    conn_move(&to, &from);
    conn_close(&from);
    loop_drive_run(5000);
    CHECK(moved == 1 && recv(pair[1], buf, sizeof buf, 0) == 4 && !memcmp(buf, "back", 4));
    close(pair[1]);
}
/* A closed stream's descriptor number may already name another socket: reading or writing
 * the closed stream fails with EBADF and leaves that socket alone. */
static void closed(void)
{
    struct conn c = {0};
    int pair[2], other[2];
    char buf[8];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair));
    CHECK(!conn_adopt(&c, pair[0]));
    conn_close(&c);
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, other));
    CHECK(other[0] == pair[0] && send(other[1], "kept", 4, 0) == 4);
    CHECK(conn_read(&c, buf, sizeof buf) == -1 && errno == EBADF);
    CHECK(conn_write(&c, "lost", 4) == -1 && errno == EBADF);
    CHECK(recv(other[0], buf, sizeof buf, 0) == 4 && !memcmp(buf, "kept", 4));
    CHECK(recv(other[1], buf, sizeof buf, 0) == -1 && errno == EAGAIN);
    close(pair[1]);
    close(other[0]);
    close(other[1]);
}
static unsigned spliced;
static void splice_done(struct conn_splice *s)
{
    conn_close(&s->side[0]);
    conn_close(&s->side[1]);
    spliced++;
}
/* Bytes cross both ways with backpressure, buffered bytes go first, and the
 * EOF half-closes its destination without losing the reverse response. */
static void splice(void)
{
    static struct conn_splice s;
    static uint8_t out[BULK_BYTES / 16], in[sizeof out];
    int a[2], b[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, a));
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, b));
    CHECK(!conn_adopt(&s.side[0], a[0]) && !conn_adopt(&s.side[1], b[0]));
    memcpy(s.buffer[1].data, "head", 4);
    s.buffer[1].used = 4;
    conn_splice_tcp(&s, splice_done);
    for (size_t i = 0; i < sizeof out; i++)
        out[i] = (uint8_t)(i * 7);
    size_t sent = 0, got = 0;
    while (got < sizeof in) {
        ssize_t n = send(a[1], out + sent, sizeof out - sent, MSG_DONTWAIT);
        sent += n > 0 ? (size_t)n : 0;
        loop_drive(2);
        while ((n = recv(b[1], in + got, sizeof in - got, MSG_DONTWAIT)) > 0)
            got += (size_t)n;
    }
    CHECK(!memcmp(in, out, sizeof in));
    char head[8];
    CHECK(loop_drive_recv(a[1], head, 4) == 4 && !memcmp(head, "head", 4));
    CHECK(!shutdown(a[1], SHUT_WR));
    CHECK(!loop_drive_recv(b[1], head, sizeof head) && spliced == 0);
    CHECK(send(b[1], "tail", 4, MSG_DONTWAIT) == 4);
    CHECK(!shutdown(b[1], SHUT_WR));
    CHECK(loop_drive_recv(a[1], head, 4) == 4 && !memcmp(head, "tail", 4));
    CHECK(!loop_drive_recv(a[1], head, sizeof head) && spliced == 1);
    close(a[1]);
    close(b[1]);
    memset(&s, 0, sizeof s);
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, a));
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, b));
    CHECK(!conn_adopt(&s.side[0], a[0]) && !conn_adopt(&s.side[1], b[0]));
    conn_splice(&s, splice_done);
    close(a[1]);
    loop_drive(2);
    CHECK(spliced == 2 && recv(b[1], head, sizeof head, MSG_DONTWAIT) == 0);
    close(b[1]);
}
int main(void)
{
    CHECK(!loop_init());
    if (UTS_HAS_NETSTACK)
        netstack_init(NULL, NULL);
    conn_init("lo");
    exchange("127.0.0.1");
    exchange("::1");
    bulk = 1;
    exchange("127.0.0.1");
    CHECK(blocked && output_ready > accepted);
    caps();
    listener_sequences();
    refusal();
    wake();
    move();
    closed();
    splice();
    conn_init(NULL);
    bulk = 0;
    exchange("127.0.0.1");
    if (UTS_HAS_NETSTACK)
        netstack_close();
    fd_printf(1, "size struct conn: %zu bytes\n", sizeof(struct conn));
    fd_printf(1, "size struct conn_listener: %zu bytes\n", sizeof(struct conn_listener));
    return 0;
}
