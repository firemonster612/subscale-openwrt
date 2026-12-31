/* Account channel windows and order session status, output drain, EOF and close.
 * Protocol behavior follows Tailscale v1.104.7 and x/crypto/ssh, BSD-3-Clause. */
#include "base/lifecycle.h"
#include "base/loop.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_forward_internal.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_session_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The state diagram: each phase steps to the next, and the client's CLOSE frees a channel in
 * any phase. */
static const uint16_t ssh_chan_successors[] = {
    [SSH_CHAN_FREE] = TO(SSH_CHAN_OPEN),
    [SSH_CHAN_OPEN] = TO(SSH_CHAN_STARTED) | TO(SSH_CHAN_FREE),
    /* The child exits, or never runs: its start fails, a recorder is required, or access is
     * revoked before the fork. */
    [SSH_CHAN_STARTED] = TO(SSH_CHAN_EXITED) | TO(SSH_CHAN_FREE),
    [SSH_CHAN_EXITED] = TO(SSH_CHAN_STATUS_SENT) | TO(SSH_CHAN_FREE),
    [SSH_CHAN_STATUS_SENT] = TO(SSH_CHAN_EOF_SENT) | TO(SSH_CHAN_FREE),
    [SSH_CHAN_EOF_SENT] = TO(SSH_CHAN_CLOSED) | TO(SSH_CHAN_FREE),
    [SSH_CHAN_CLOSED] = TO(SSH_CHAN_FREE),
};
void ssh_chan_enter(struct ssh_chan *ch, enum ssh_chan_phase next)
{
    lifecycle_check(ssh_chan_successors, ch->phase, next);
    ch->phase = next;
}
int ssh_chan_message(struct ssh_chan *ch, uint8_t message)
{
    struct ssh_writer w = ssh_conn_writer(ch->conn, message);
    return ssh_wire_put_u32(&w, ch->remote) || ssh_conn_commit(ch->conn, &w) ? -1 : 0;
}
int ssh_chan_open_failure(struct ssh_conn *c, uint32_t remote, uint32_t reason, const char *text)
{
    struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_CHANNEL_OPEN_FAILURE);
    return ssh_wire_put_u32(&w, remote) || ssh_wire_put_u32(&w, reason) ||
            ssh_conn_text(&w, text) || ssh_conn_text(&w, "en") || ssh_conn_commit(c, &w)
        ? -1
        : 0;
}
static int channel_open(struct ssh_conn *c, struct ssh_slice body)
{
    struct ssh_slice name;
    uint32_t remote, window, packet;
    if (ssh_wire_string(&body, &name))
        return -1;
#ifndef UTS_NO_SSH_EXTRAS
    if (!ssh_wire_is(name, "session"))
        return ssh_forward_direct(c, name, body);
#endif
    if (ssh_wire_u32(&body, &remote) || ssh_wire_u32(&body, &window) ||
        ssh_wire_u32(&body, &packet))
        return -1;
#ifdef UTS_NO_SSH_EXTRAS
    if (!ssh_wire_is(name, "session"))
        return ssh_chan_open_failure(c, remote, SSH_OPEN_UNKNOWN_CHANNEL_TYPE,
                                     "unsupported channel type");
#endif
    if (body.n || packet < 9 || packet > (1u << 31))
        return -1;
    for (unsigned i = 0; i < SSH_SESSIONS; i++) {
        struct ssh_chan *ch = &c->channels[i];
        if (ch->phase != SSH_CHAN_FREE)
            continue;
        memset(ch, 0, sizeof *ch);
        ch->conn = c;
        ch->early = c->io.early[i];
        ssh_chan_enter(ch, SSH_CHAN_OPEN);
        ch->slave = -1;
        ch->remote = remote;
        ch->send_window = window;
        ch->send_packet = packet;
        ch->recv_window = SSH_CHANNEL_WINDOW;
        ch->input.fd = ch->output.fd = ch->error.fd = -1;
        struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_CHANNEL_OPEN_CONFIRMATION);
        return ssh_wire_put_u32(&w, remote) || ssh_wire_put_u32(&w, i) ||
                ssh_wire_put_u32(&w, SSH_CHANNEL_WINDOW) ||
                ssh_wire_put_u32(&w, SSH_CHANNEL_PACKET) || ssh_conn_commit(c, &w)
            ? -1
            : 0;
    }
    return ssh_chan_open_failure(c, remote, SSH_OPEN_RESOURCE_SHORTAGE, "session limit reached");
}
int ssh_chan_text(struct ssh_chan *ch, int stderr_stream, const char *text)
{
    size_t n = strlen(text);
    if (n > ch->send_window || n > ch->send_packet)
        return -1;
    struct ssh_writer w = ssh_conn_writer(
        ch->conn, stderr_stream && !ch->pty ? SSH_MSG_CHANNEL_EXTENDED_DATA : SSH_MSG_CHANNEL_DATA);
    if (ssh_wire_put_u32(&w, ch->remote) ||
        (stderr_stream && !ch->pty && ssh_wire_put_u32(&w, 1)) ||
        ssh_wire_put_string(&w, (struct ssh_slice){(const uint8_t *)text, n}) ||
        ssh_conn_commit(ch->conn, &w))
        return -1;
    ch->send_window -= (uint32_t)n;
    return 0;
}
void ssh_chan_exit(struct ssh_chan *ch, uint32_t status)
{
    ssh_chan_enter(ch, SSH_CHAN_EXITED);
    ch->status = status;
    loop_timer_stop(&ch->timer);
    ssh_conn_wake(ch->conn);
}
static int send_status(struct ssh_chan *ch)
{
    struct ssh_writer w = ssh_conn_writer(ch->conn, SSH_MSG_CHANNEL_REQUEST);
    if (ssh_wire_put_u32(&w, ch->remote) || ssh_conn_text(&w, "exit-status") || w.n == w.cap)
        return -1;
    w.p[w.n++] = 0;
    if (ssh_wire_put_u32(&w, ch->status) || ssh_conn_commit(ch->conn, &w))
        return -1;
    ssh_chan_enter(ch, SSH_CHAN_STATUS_SENT);
    return 0;
}
static int adjust(struct ssh_chan *ch)
{
    struct ssh_writer w = ssh_conn_writer(ch->conn, SSH_MSG_CHANNEL_WINDOW_ADJUST);
    if (ssh_wire_put_u32(&w, ch->remote) || ssh_wire_put_u32(&w, ch->consumed) ||
        ssh_conn_commit(ch->conn, &w))
        return -1;
    ch->recv_window += ch->consumed;
    ch->consumed = 0;
    return 0;
}
static int owe_status(struct ssh_chan *ch)
{
    return ch->phase == SSH_CHAN_EXITED ? send_status(ch) : 0;
}
static int owe_adjust(struct ssh_chan *ch)
{
    return ch->consumed ? adjust(ch) : 0;
}
/* EOF follows the exit status once both of the child's output streams are read to the end. */
static int owe_eof(struct ssh_chan *ch)
{
    if (ch->phase != SSH_CHAN_STATUS_SENT || ch->output.fd >= 0 || ch->error.fd >= 0)
        return 0;
    if (ssh_chan_message(ch, SSH_MSG_CHANNEL_EOF))
        return -1;
    ssh_chan_enter(ch, SSH_CHAN_EOF_SENT);
    return 0;
}
static int owe_close(struct ssh_chan *ch)
{
    if (ch->phase != SSH_CHAN_EOF_SENT)
        return 0;
    if (ssh_chan_message(ch, SSH_MSG_CHANNEL_CLOSE))
        return -1;
    ssh_chan_enter(ch, SSH_CHAN_CLOSED);
    ssh_child_close(ch);
    return 0;
}
int ssh_chan_pump(struct ssh_conn *c)
{
    /* What a channel owes, in order. Each step sends at most one packet, and any packet
     * may start a rekey (ssh_conn_commit), after which only key exchange may be sent. */
    static int (*const steps[])(struct ssh_chan *) = {owe_status, owe_adjust, ssh_child_poll,
                                                      owe_eof, owe_close};
    if (c->tx_n)
        return 0;
    for (unsigned i = 0; i < SSH_SESSIONS; i++) {
        struct ssh_chan *ch = &c->channels[i];
        for (unsigned s = 0; s < sizeof steps / sizeof *steps; s++) {
            if (c->phase != SSH_READY || ch->phase == SSH_CHAN_FREE || ch->phase == SSH_CHAN_CLOSED)
                break;
            if (steps[s](ch))
                return -1;
        }
    }
    return 0;
}
void ssh_chan_close_all(struct ssh_conn *c)
{
    ssh_forward_close_all(c);
    for (unsigned i = 0; i < SSH_SESSIONS; i++)
        if (c->channels[i].phase != SSH_CHAN_FREE)
            ssh_child_close(&c->channels[i]);
    c->pending.n = 0;
    c->channel = NULL;
}
static int channel_data(struct ssh_chan *ch, struct ssh_slice body)
{
    struct ssh_slice data;
    if (ssh_wire_string(&body, &data) || body.n || data.n > SSH_CHANNEL_PACKET ||
        data.n > ch->recv_window || ch->eof || ch->phase == SSH_CHAN_CLOSED)
        return -1;
    ch->recv_window -= (uint32_t)data.n;
    if (!data.n)
        return 0;
    if (ch->phase == SSH_CHAN_OPEN) {
        memcpy(ch->early + ch->early_n, data.p, data.n);
        ch->early_n += (uint32_t)data.n;
        return 0;
    }
    ch->conn->channel = ch;
    ch->conn->pending = data;
    return ssh_child_input(ch);
}
int ssh_chan_packet(struct ssh_conn *c, enum ssh_msg message, struct ssh_slice body)
{
    if (message == SSH_MSG_CHANNEL_OPEN)
        return channel_open(c, body);
    uint32_t id, amount;
    if (ssh_wire_u32(&body, &id))
        return -1;
    if (id >= SSH_SESSIONS)
#ifndef UTS_NO_SSH_EXTRAS
        return ssh_forward_packet(c, id - SSH_SESSIONS, message, body);
#else
        return -1;
#endif
    if (c->channels[id].phase == SSH_CHAN_FREE)
        return -1;
    struct ssh_chan *ch = &c->channels[id];
    switch (message) {
    case SSH_MSG_CHANNEL_WINDOW_ADJUST:
        if (ssh_wire_u32(&body, &amount) || body.n || amount > UINT32_MAX - ch->send_window)
            return -1;
        ch->send_window += amount;
        return 0;
    case SSH_MSG_CHANNEL_DATA:
        return channel_data(ch, body);
    case SSH_MSG_CHANNEL_EOF:
        if (body.n)
            return -1;
        ch->eof = 1;
        return ssh_child_poll(ch);
    case SSH_MSG_CHANNEL_CLOSE:
        if (body.n || (ch->phase != SSH_CHAN_CLOSED && ssh_chan_message(ch, SSH_MSG_CHANNEL_CLOSE)))
            return -1;
        ssh_child_close(ch);
        if (c->channel == ch) {
            c->pending.n = 0;
            c->channel = NULL;
        }
        ssh_chan_enter(ch, SSH_CHAN_FREE);
        return 0;
    case SSH_MSG_CHANNEL_REQUEST:
        return ch->phase == SSH_CHAN_CLOSED ? 0 : ssh_session_request(ch, body);
    default:
        return -1;
    }
}
