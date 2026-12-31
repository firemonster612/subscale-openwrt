/* Drive bounded SSH connection I/O, framing, login grace and idle timeout on the daemon loop. */
#include "base/fmt.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "conn/conn.h"
#include "control/control.h"
#include "crypto/crypto.h"
#include "metrics/metrics.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_forward_internal.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_server.h"
#include "ssh/ssh_session_internal.h"
#include "ssh/ssh_testing.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>

static struct ssh_conn ssh_connections[SSH_CONNECTIONS];

int ssh_conn_text(struct ssh_writer *w, const char *text)
{
    return ssh_wire_put_string(w, (struct ssh_slice){(const uint8_t *)text, strlen(text)});
}
struct ssh_writer ssh_conn_writer(struct ssh_conn *c, uint8_t message)
{
    size_t left = sizeof c->io.tx - c->tx_n;
    size_t overhead = SSH_PACKET_OVERHEAD + 5;
    struct ssh_writer w = {c->io.tx + c->tx_n + (left > overhead ? 5 : 0), 0,
                           left > overhead ? left - overhead : 0};
    if (w.cap)
        w.p[w.n++] = message;
    return w;
}
int ssh_conn_commit(struct ssh_conn *c, const struct ssh_writer *w)
{
    if (!w->n)
        return -1;
    uint8_t padding[12];
    random_bytes(padding, sizeof padding);
    int n = ssh_wire_seal(&c->out, c->io.tx + c->tx_n, sizeof c->io.tx - c->tx_n, w->n, padding);
    if (n < 0)
        return -1;
    c->tx_n += (size_t)n;
    c->write_bytes += w->n;
    return ssh_transport_rekey(c);
}
int ssh_conn_disconnect(struct ssh_conn *c, uint32_t reason, const char *message)
{
    struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_DISCONNECT);
    if (ssh_wire_put_u32(&w, reason) || ssh_conn_text(&w, message) || ssh_conn_text(&w, ""))
        return -1;
    c->closing = 1;
    return ssh_conn_commit(c, &w);
}
static void close_conn(struct ssh_conn *c)
{
    metric_change(SSH_FETCH_ERROR, c->auth == SSH_AUTH_HELD);
    control_noise_cancel(c);
    loop_timer_stop(&c->expiry);
    ssh_chan_close_all(c);
    conn_close(&c->conn);
    loop_timer_stop(&c->grace);
    loop_timer_stop(&c->idle);
    crypto_wipe(c->io.rx, c->rx_n);
    crypto_wipe(c->io.tx, c->tx_n);
    crypto_wipe(c, offsetof(struct ssh_conn, io));
}
void ssh_conn_close_all(void)
{
    for (unsigned i = 0; i < SSH_CONNECTIONS; i++)
        if (ssh_connections[i].conn.ready)
            close_conn(&ssh_connections[i]);
}
void ssh_conn_recheck_all(void)
{
    for (unsigned i = 0; i < SSH_CONNECTIONS; i++) {
        struct ssh_conn *c = &ssh_connections[i];
        if (c->conn.ready && c->auth == SSH_AUTH_DONE && !c->closing)
            (void)ssh_access_recheck(c);
    }
}
void ssh_log_id(char out[SSH_LOG_ID], const char *prefix)
{
    char when[48];
    fmt_time(when, sizeof when, (int64_t)time(NULL), 0, 0);
    size_t n = fmt_copy(out, SSH_LOG_ID, prefix);
    for (const char *p = when; *p != 'Z' && n < SSH_LOG_ID - 12; p++)
        if (*p != '-' && *p != ':')
            out[n++] = *p;
    out[n++] = '-';
    uint8_t random[5];
    random_bytes(random, sizeof random);
    hex_encode(out + n, random, sizeof random);
}
static void grace_expired(struct loop_timer *t)
{
    struct ssh_conn *c = container_of(t, struct ssh_conn, grace);
    log_printf("%s: ssh: login grace period expired before authentication completed; closing "
               "connection",
               c->id);
    close_conn(c);
}
/* The client never sent its version line; the reference's handshake deadline closes such a
 * connection without a log line. */
static void version_expired(struct loop_timer *t)
{
    close_conn(container_of(t, struct ssh_conn, grace));
}
/* Login grace counts from accept; the version wait covered its start. */
static void arm_grace(struct ssh_conn *c)
{
    uint64_t grace = ssh_knobs()->login_grace_ms, elapsed = loop_now() - c->accepted;
    int waiting = c->phase == SSH_VERSION_EXCHANGE && grace > SSH_VERSION_WAIT_MS;
    c->grace.cb = waiting ? version_expired : grace_expired;
    loop_timer_set(&c->grace, waiting ? SSH_VERSION_WAIT_MS : grace - elapsed);
}
static void idle_expired(struct loop_timer *t)
{
    close_conn(container_of(t, struct ssh_conn, idle));
}
/* Bytes moved: the idle timeout starts again, as gliderssh's deadline does on each I/O. */
static void active(struct ssh_conn *c)
{
    if (ssh_knobs()->idle_ms)
        loop_timer_set(&c->idle, ssh_knobs()->idle_ms);
}
static int flush(struct ssh_conn *c)
{
    while (c->tx_sent < c->tx_n) {
        ssize_t n = conn_write(&c->conn, c->io.tx + c->tx_sent, c->tx_n - c->tx_sent);
        if (n < 0)
            return errno == EAGAIN ? 0 : -1;
        if (!n)
            return -1;
        active(c);
        c->tx_sent += (size_t)n;
    }
    crypto_wipe(c->io.tx, c->tx_n);
    c->tx_n = c->tx_sent = 0;
    if (c->revoked) {
        unsigned open = 0;
        for (unsigned i = 0; i < SSH_SESSIONS; i++)
            open +=
                c->channels[i].phase != SSH_CHAN_FREE && c->channels[i].phase != SSH_CHAN_CLOSED;
        if (!open)
            c->closing = 1;
    }
    return c->closing ? -1 : ssh_transport_rekey(c);
}
static int version_byte(struct ssh_conn *c)
{
    if (c->io.rx[c->rx_n - 1] != '\n')
        return c->rx_n >= sizeof c->version + 1 ? -1 : 0;
    size_t n = c->rx_n - 1;
    if (n && c->io.rx[n - 1] == '\r')
        n--;
    if (n > 253 || n < 8 || memchr(c->io.rx, 0, n) ||
        (memcmp(c->io.rx, LIT("SSH-2.0-")) != 0 &&
         (n < 9 || memcmp(c->io.rx, LIT("SSH-1.99-")) != 0)))
        return -1;
    memcpy(c->version, c->io.rx, n);
    c->version[n] = 0;
    c->rx_n = 0;
    c->rx_need = 4;
    int result = ssh_transport_start(c);
    if (c->grace.cb == version_expired)
        arm_grace(c);
    return result;
}
static int input_blocked(const struct ssh_conn *c)
{
#ifndef UTS_NO_SSH_EXTRAS
    if (c->phase == SSH_READY && c->forward_job.kind)
        return 1;
#endif
    return c->pending.n ||
        (c->phase == SSH_READY && c->public_offer_n && c->auth == SSH_AUTH_REQUESTS);
}
static void reset_receive(struct ssh_conn *c)
{
    c->channel = NULL;
#ifndef UTS_NO_SSH_EXTRAS
    c->pending_forward = NULL;
#endif
    crypto_wipe(c->io.rx, c->rx_n);
    c->rx_n = 0;
    c->rx_need = 4;
}
/* Returns 1 after reading to EAGAIN, 0 when it stopped earlier, -1 to close. */
static int receive(struct ssh_conn *c)
{
    if (input_blocked(c))
        return 0;
    if (c->channel
#ifndef UTS_NO_SSH_EXTRAS
        || c->pending_forward
#endif
    )
        reset_receive(c);
    for (unsigned batch = 0; batch < 256 && !c->tx_n && !input_blocked(c); batch++) {
        ssize_t n = conn_read(&c->conn, c->io.rx + c->rx_n, c->rx_need - c->rx_n);
        if (n < 0)
            return errno == EAGAIN ? 1 : -1;
        if (!n)
            return -1;
        active(c);
        c->rx_n += (size_t)n;
        if (c->phase == SSH_VERSION_EXCHANGE) {
            if (version_byte(c))
                return -1;
            if (c->phase == SSH_VERSION_EXCHANGE)
                c->rx_need++;
            continue;
        }
        if (c->rx_n < c->rx_need)
            continue;
        if (c->rx_need == 4) {
            int bytes = ssh_wire_size(&c->in, c->io.rx);
            if (bytes < 0)
                return -1;
            c->rx_need = (size_t)bytes;
            continue;
        }
        struct ssh_slice payload;
        if (ssh_wire_open(&c->in, c->io.rx, c->rx_n, &payload))
            return -1;
        c->read_bytes += payload.n;
        if (ssh_transport_packet(c, payload))
            return -1;
        if (!c->pending.n)
            reset_receive(c);
    }
    return 0;
}
/* Readiness is edge-triggered: whenever input may remain unread and nothing
 * blocks it, wake to read it rather than wait for an edge that will not come. */
static void io_ready(struct conn *conn, unsigned events)
{
    struct ssh_conn *c = container_of(conn, struct ssh_conn, conn);
    int drained = -1;
    if (events != CONN_HUP && !flush(c))
        drained = c->tx_n ? 0 : receive(c);
    if (drained < 0 || flush(c) || ssh_auth_flush(c) || ssh_chan_pump(c) || ssh_forward_pump(c)) {
        close_conn(c);
        return;
    }
    int sent = c->tx_n != 0;
    if (flush(c)) {
        close_conn(c);
        return;
    }
    for (unsigned i = 0; i < SSH_SESSIONS; i++)
        if (c->channels[i].phase != SSH_CHAN_FREE && ssh_child_poll(&c->channels[i])) {
            close_conn(c);
            return;
        }
    if ((sent || !drained) && !c->tx_n && !input_blocked(c))
        conn_wake(conn);
}
void ssh_conn_wake(struct ssh_conn *c)
{
    if (c->conn.ready)
        conn_wake(&c->conn);
}
size_t ssh_test_take_sent(struct ssh_conn *c, uint8_t *out, size_t cap)
{
    size_t n = c->tx_n - c->tx_sent;
    if (!n || n > cap)
        return 0;
    memcpy(out, c->io.tx + c->tx_sent, n);
    crypto_wipe(c->io.tx, c->tx_n);
    c->tx_n = c->tx_sent = 0;
    return n;
}
void ssh_conn_reset(struct ssh_conn *c, const struct netaddr *src, const struct netaddr *dst)
{
    memset(c, 0, offsetof(struct ssh_conn, io));
    c->src = *src;
    c->dst = *dst;
    c->rx_need = 1;
    ssh_log_id(c->id, "ssh-conn-");
}
static unsigned slots_held(const struct netaddr *src)
{
    unsigned n = 0;
    for (unsigned i = 0; i < SSH_CONNECTIONS; i++)
        n += ssh_connections[i].conn.ready && netaddr_ip_equal(&ssh_connections[i].src, src);
    return n;
}
/* The connection a full pool gives up: unauthenticated, from the source holding the most
 * slots, the oldest of those. NULL when every connection has authenticated. */
static struct ssh_conn *eviction_victim(void)
{
    struct ssh_conn *victim = NULL;
    unsigned victim_slots = 0;
    for (unsigned i = 0; i < SSH_CONNECTIONS; i++) {
        struct ssh_conn *c = &ssh_connections[i];
        if (!c->conn.ready || c->auth == SSH_AUTH_DONE)
            continue;
        unsigned slots = slots_held(&c->src);
        if (!victim || slots > victim_slots ||
            (slots == victim_slots && c->accepted < victim->accepted)) {
            victim = c;
            victim_slots = slots;
        }
    }
    return victim;
}
static struct ssh_conn *free_slot(void)
{
    for (unsigned i = 0; i < SSH_CONNECTIONS; i++)
        if (!ssh_connections[i].conn.ready)
            return &ssh_connections[i];
    /* A closed peer whose EOF callback has not run yet frees its slot here. */
    for (unsigned i = 0; i < SSH_CONNECTIONS; i++) {
        struct ssh_conn *old = &ssh_connections[i];
        io_ready(&old->conn, CONN_IN);
        if (!old->conn.ready)
            return old;
    }
    struct ssh_conn *victim = eviction_victim();
    if (victim) {
        log_printf("%s: ssh: connection limit reached; closing unauthenticated connection",
                   victim->id);
        close_conn(victim);
    }
    return victim;
}
struct conn *ssh_conn_accept(const struct netaddr *src, const struct netaddr *dst)
{
    struct ssh_conn *c = free_slot();
    if (!c)
        return NULL;
    ssh_conn_reset(c, src, dst);
    c->accepted = loop_now();
    c->conn.ready = io_ready;
    c->idle.cb = idle_expired;
    memcpy(c->io.tx, SSH_VERSION "\r\n", sizeof SSH_VERSION + 1);
    c->tx_n = sizeof SSH_VERSION + 1;
    arm_grace(c);
    active(c);
    /* The server's version goes out first, before the client sends anything. */
    conn_wake(&c->conn);
    return &c->conn;
}
