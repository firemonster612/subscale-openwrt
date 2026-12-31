/* Relay SSH forwarding channels using the transport's receive and transmit packets. */
#include "base/bytes.h"
#include "base/lifecycle.h"
#include "base/loop.h"
#include "base/loop_child.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_forward_internal.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_session_internal.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

static const uint8_t forward_successors[] = {
    [SSH_FWD_FREE] = TO(SSH_FWD_ALLOCATED),
    [SSH_FWD_ALLOCATED] = TO(SSH_FWD_OFFERED) | TO(SSH_FWD_OPEN) | TO(SSH_FWD_FREE),
    [SSH_FWD_OFFERED] = TO(SSH_FWD_OPEN) | TO(SSH_FWD_FREE),
    [SSH_FWD_OPEN] = TO(SSH_FWD_CLOSING) | TO(SSH_FWD_FREE),
    [SSH_FWD_CLOSING] = TO(SSH_FWD_FREE),
};
static void forward_enter(struct ssh_forward *f, enum ssh_forward_phase next)
{
    lifecycle_check(forward_successors, f->phase, next);
    f->phase = next;
}
struct ssh_forward *ssh_forward_alloc(struct ssh_conn *c)
{
    for (unsigned i = 0; i < SSH_FORWARDS; i++) {
        struct ssh_forward *f = &c->forwards[i];
        if (f->phase == SSH_FWD_FREE) {
            *f = (struct ssh_forward){.owner = c, .recv_window = SSH_FORWARD_WINDOW};
            forward_enter(f, SSH_FWD_ALLOCATED);
            return f;
        }
    }
    return NULL;
}
static void close_stream(struct ssh_forward *f)
{
    conn_close(&f->stream);
    if (f->relay)
        loop_child_kill(f->relay);
    f->relay = 0;
}
void ssh_forward_drop(struct ssh_forward *f)
{
    close_stream(f);
    if (f->owner->pending_forward == f)
        f->owner->pending.n = 0;
    forward_enter(f, SSH_FWD_FREE);
}
static void write_pending(struct ssh_forward *f)
{
    struct ssh_slice *d = &f->owner->pending;
    while (d->n) {
        ssize_t n = conn_write(&f->stream, d->p, d->n);
        if (n < 0 && errno == EAGAIN)
            return;
        if (n <= 0) {
            f->consumed += (uint32_t)d->n;
            d->n = 0;
            return;
        }
        d->p += n;
        d->n -= (size_t)n;
        f->consumed += (uint32_t)n;
    }
}
static void stream_ready(struct conn *stream, unsigned events)
{
    struct ssh_forward *f = container_of(stream, struct ssh_forward, stream);
    if ((events & (CONN_OUT | CONN_HUP)) && f->owner->pending_forward == f)
        write_pending(f);
    ssh_conn_wake(f->owner);
}
int ssh_forward_attach(struct ssh_forward *f, int fd)
{
    f->stream.ready = stream_ready;
    return conn_adopt(&f->stream, fd);
}
static uint32_t channel_id(const struct ssh_forward *f)
{
    return SSH_SESSIONS + (uint32_t)(f - f->owner->forwards);
}
static int channel_info(struct ssh_writer *w, const struct ssh_forward *f)
{
    return ssh_wire_put_u32(w, channel_id(f)) || ssh_wire_put_u32(w, SSH_FORWARD_WINDOW) ||
        ssh_wire_put_u32(w, SSH_CHANNEL_PACKET);
}
int ssh_forward_confirm(struct ssh_forward *f)
{
    struct ssh_conn *c = f->owner;
    struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_CHANNEL_OPEN_CONFIRMATION);
    forward_enter(f, SSH_FWD_OPEN);
    return ssh_wire_put_u32(&w, f->remote) || channel_info(&w, f) || ssh_conn_commit(c, &w) ? -1
                                                                                            : 0;
}
int ssh_forward_offer(struct ssh_forward *f, const struct ssh_forward_listener *l,
                      const struct netaddr *origin)
{
    struct ssh_conn *c = f->owner;
    struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_CHANNEL_OPEN);
    const char *name =
        l->kind == SSH_FWD_UNIX_LISTEN ? "forwarded-streamlocal@openssh.com" : "forwarded-tcpip";
    if (l->agent)
        name = "auth-agent@openssh.com";
    if (ssh_conn_text(&w, name) || channel_info(&w, f))
        return -1;
    if (l->kind == SSH_FWD_UNIX_LISTEN) {
        if (ssh_conn_text(&w, l->name) || ssh_conn_text(&w, ""))
            return -1;
    } else if (l->kind == SSH_FWD_TCP_LISTEN) {
        char host[NETADDR_TEXT_MAX];
        if (netaddr_format(origin, host, sizeof host) < 0 || ssh_conn_text(&w, l->name) ||
            ssh_wire_put_u32(&w, l->port) || ssh_conn_text(&w, host) ||
            ssh_wire_put_u32(&w, origin->port))
            return -1;
    }
    forward_enter(f, SSH_FWD_OFFERED);
    f->agent = l->agent;
    return ssh_conn_commit(c, &w);
}
static int message(struct ssh_forward *f, uint8_t m)
{
    struct ssh_writer w = ssh_conn_writer(f->owner, m);
    return ssh_wire_put_u32(&w, f->remote) || ssh_conn_commit(f->owner, &w) ? -1 : 0;
}
static int read_stream(struct ssh_forward *f)
{
    struct ssh_conn *c = f->owner;
    struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_CHANNEL_DATA);
    if (ssh_wire_put_u32(&w, f->remote) || w.cap - w.n < 4)
        return -1;
    size_t n = SSH_CHANNEL_PACKET;
    if (n > f->send_window)
        n = f->send_window;
    if (n > f->send_packet)
        n = f->send_packet;
    ssize_t got = conn_read(&f->stream, w.p + w.n + 4, n);
    if (got < 0 && errno == EAGAIN)
        return 0;
    if (got <= 0) {
        f->local_eof = 1;
        return 0;
    }
    put_be32(w.p + w.n, (uint32_t)got);
    w.n += 4 + (size_t)got;
    f->send_window -= (uint32_t)got;
    return ssh_conn_commit(c, &w);
}
int ssh_forward_stream_pump(struct ssh_forward *f)
{
    struct ssh_conn *c = f->owner;
    if (f->phase != SSH_FWD_OPEN)
        return 0;
    if (f->consumed) {
        struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_CHANNEL_WINDOW_ADJUST);
        if (ssh_wire_put_u32(&w, f->remote) || ssh_wire_put_u32(&w, f->consumed) ||
            ssh_conn_commit(c, &w))
            return -1;
        f->recv_window += f->consumed;
        f->consumed = 0;
        return 0;
    }
    if (!f->local_eof && f->send_window && read_stream(f))
        return -1;
    if (!f->local_eof)
        return 0;
    if (!f->sent_eof) {
        f->sent_eof = 1;
        return message(f, SSH_MSG_CHANNEL_EOF);
    }
    if (!f->received_eof)
        return 0;
    close_stream(f);
    forward_enter(f, SSH_FWD_CLOSING);
    return message(f, SSH_MSG_CHANNEL_CLOSE);
}
static int accept_offer(struct ssh_forward *f, enum ssh_msg m, struct ssh_slice body)
{
    if (m == SSH_MSG_CHANNEL_OPEN_FAILURE) {
        ssh_forward_drop(f);
        return 0;
    }
    if (m != SSH_MSG_CHANNEL_OPEN_CONFIRMATION || ssh_wire_u32(&body, &f->remote) ||
        ssh_wire_u32(&body, &f->send_window) || ssh_wire_u32(&body, &f->send_packet) || body.n ||
        !f->send_packet || f->send_packet > (1u << 31))
        return -1;
    forward_enter(f, SSH_FWD_OPEN);
    return 0;
}
static int channel_data(struct ssh_forward *f, struct ssh_slice body)
{
    struct ssh_slice data;
    if (ssh_wire_string(&body, &data) || body.n || data.n > SSH_CHANNEL_PACKET ||
        data.n > f->recv_window || f->received_eof)
        return -1;
    f->recv_window -= (uint32_t)data.n;
    f->owner->pending = data;
    f->owner->pending_forward = f;
    write_pending(f);
    return 0;
}
int ssh_forward_packet(struct ssh_conn *c, uint32_t id, enum ssh_msg m, struct ssh_slice body)
{
    if (id >= SSH_FORWARDS)
        return -1;
    struct ssh_forward *f = &c->forwards[id];
    if (f->phase == SSH_FWD_OFFERED)
        return accept_offer(f, m, body);
    if (f->phase != SSH_FWD_OPEN && f->phase != SSH_FWD_CLOSING)
        return -1;
    uint32_t n;
    struct ssh_slice name;
    switch (m) {
    case SSH_MSG_CHANNEL_WINDOW_ADJUST:
        if (ssh_wire_u32(&body, &n) || body.n || n > UINT32_MAX - f->send_window)
            return -1;
        f->send_window += n;
        return 0;
    case SSH_MSG_CHANNEL_DATA:
        return f->phase == SSH_FWD_OPEN ? channel_data(f, body) : 0;
    case SSH_MSG_CHANNEL_EOF:
        if (body.n)
            return -1;
        if (!f->received_eof) {
            f->received_eof = 1;
            conn_shutdown(&f->stream);
        }
        return 0;
    case SSH_MSG_CHANNEL_CLOSE:
        if (body.n || (f->phase == SSH_FWD_OPEN && message(f, SSH_MSG_CHANNEL_CLOSE)))
            return -1;
        ssh_forward_drop(f);
        return 0;
    case SSH_MSG_CHANNEL_REQUEST:
        if (ssh_wire_string(&body, &name) || !body.n)
            return -1;
        return body.p[0] ? message(f, SSH_MSG_CHANNEL_FAILURE) : 0;
    default:
        return -1;
    }
}
