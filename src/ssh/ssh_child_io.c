/* Move bytes between session children and SSH packets on the daemon's single event loop. */
#define _GNU_SOURCE
#include "base/bytes.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/loop_child.h"
#include "crypto/crypto.h"
#include "metrics/metrics.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_forward_internal.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_server.h"
#include "ssh/ssh_session_internal.h"
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

enum {
    /* One child per session of every connection. */
    SSH_CHILDREN = SSH_CONNECTIONS * SSH_SESSIONS
};
/* The bits of ssh_chan.registered: which of the child's descriptors are in the loop. */
enum ssh_child_io_bit {
    SSH_CHILD_INPUT_BIT = 1,
    SSH_CHILD_OUTPUT_BIT = 2,
    SSH_CHILD_ERROR_BIT = 4
};

/* Every forked child until it is reaped, and its channel until the channel closes. */
static struct ssh_child {
    struct loop_child watch;
    struct ssh_chan *chan;
} ssh_children[SSH_CHILDREN];
_Static_assert(SSH_CHILDREN <= 16, "ssh_chan.child_slot holds a child's index in four bits");

/* io's enum ssh_child_io_bit, in the byte ch->registered stores. */
static uint8_t io_bit(const struct ssh_chan *ch, const struct loop_fd *io)
{
    if (io == &ch->input)
        return SSH_CHILD_INPUT_BIT;
    return io == &ch->output ? SSH_CHILD_OUTPUT_BIT : SSH_CHILD_ERROR_BIT;
}
static void close_io(struct ssh_chan *ch, struct loop_fd *io)
{
    uint8_t bit = io_bit(ch, io);
    if (ch->registered & bit)
        loop_del(io);
    ch->registered &= (uint8_t)~bit;
    if (io->fd >= 0)
        close(io->fd);
    if (ch->pty && io == &ch->output)
        ch->input.fd = -1;
    io->fd = -1;
}
static void close_slave(struct ssh_chan *ch)
{
    if (ch->slave >= 0)
        close(ch->slave);
    ch->slave = -1;
}
void ssh_child_close(struct ssh_chan *ch)
{
    ssh_forward_agent_close(ch);
    if (UTS_HAS_CLIENTMETRICS && ch->running) {
        metric_change(SSH_SESSIONS, -1);
        ch->running = 0;
    }
    loop_timer_stop(&ch->timer);
    close_slave(ch);
    if (ch->early_n)
        crypto_wipe(ch->early, ch->early_n);
    ch->early_n = ch->early_sent = 0;
    if (ch->conn->channel == ch)
        ch->conn->pending.n = 0;
    if (ch->pgid) {
        kill(-ch->pgid, SIGKILL);
        if (ch->phase == SSH_CHAN_STARTED) {
            kill(ch->pgid, SIGKILL);
            ssh_children[ch->child_slot].chan = NULL;
        }
        ch->pgid = 0;
    }
    if (!ch->pty)
        close_io(ch, &ch->input);
    close_io(ch, &ch->output);
    close_io(ch, &ch->error);
}
static void drain_expired(struct loop_timer *t)
{
    struct ssh_chan *ch = container_of(t, struct ssh_chan, timer);
    close_io(ch, &ch->output);
    close_io(ch, &ch->error);
    ssh_conn_wake(ch->conn);
}
static void child_exited(struct loop_fd *f, uint32_t events)
{
    (void)events;
    struct loop_child *watch = container_of(f, struct loop_child, readiness);
    int status = loop_child_reap_watch(watch, NULL);
    struct ssh_child *child = container_of(watch, struct ssh_child, watch);
    struct ssh_chan *ch = child->chan;
    child->chan = NULL;
    if (!ch)
        return;
    if (ch->terminating)
        kill(-ch->pgid, SIGKILL);
    ssh_forward_agent_close(ch);
    close_slave(ch);
    uint32_t code = 255;
    if (status >= 0)
        code =
            WIFEXITED(status) ? (uint32_t)WEXITSTATUS(status) : 128u + (unsigned)WTERMSIG(status);
    ssh_chan_exit(ch, code);
    ch->timer.cb = drain_expired;
    loop_timer_set(&ch->timer, ssh_knobs()->drain_ms);
}
void ssh_server_reap_children(void)
{
    for (unsigned i = 0; i < SSH_CHILDREN; i++) {
        struct loop_child *watch = &ssh_children[i].watch;
        if (loop_child_pid(watch))
            (void)loop_child_reap_watch(watch, NULL);
    }
}
static void timeout(struct loop_timer *t)
{
    struct ssh_chan *ch = container_of(t, struct ssh_chan, timer);
    if (ch->pgid && ch->phase == SSH_CHAN_STARTED) {
        if (ch->terminating) {
            kill(-ch->pgid, SIGKILL);
            return;
        }
        char duration[FMT_DURATION_MAX], text[128];
        fmt_duration(duration, sizeof duration, ch->conn->duration_ns);
        fmt(text, sizeof text, "\r\n\r\nSession timeout of %s elapsed.\r\n\r\n", duration);
        if (ssh_chan_text(ch, 1, text))
            ch->conn->closing = 1;
        if (kill(-ch->pgid, SIGHUP) && errno == ESRCH)
            kill(ch->pgid, SIGHUP);
        ch->timer.cb = timeout;
        loop_timer_set(&ch->timer, ssh_knobs()->hangup_ms);
        ch->terminating = 1;
        ssh_conn_wake(ch->conn);
    }
}
int ssh_child_fork(struct ssh_chan *ch)
{
    for (unsigned i = 0; i < SSH_CHILDREN; i++) {
        struct ssh_child *child = &ssh_children[i];
        (void)loop_child_check(&child->watch);
        if (loop_child_pid(&child->watch))
            continue;
        pid_t pid = fork();
        if (pid <= 0)
            return (int)pid;
        loop_child_watch(&child->watch, pid, child_exited);
        ch->pgid = pid;
        ch->child_slot = (uint8_t)i;
        child->chan = ch;
        if (ch->conn->duration_ns) {
            ch->timer.cb = timeout;
            int64_t ns = ch->conn->duration_ns;
            loop_timer_set(&ch->timer, ns < 0 ? 0 : (uint64_t)ns / 1000000);
        }
        return (int)pid;
    }
    /* Every child slot is taken: fork's error when the process limit is reached. */
    errno = EAGAIN;
    return -1;
}
static int watch(struct ssh_chan *ch, struct loop_fd *io, uint32_t events)
{
    if (io->fd < 0)
        return 0;
    uint8_t bit = io_bit(ch, io);
    if (ch->registered & bit) {
        if (events)
            return loop_mod(io, events);
        loop_del(io);
        ch->registered &= (uint8_t)~bit;
        return 0;
    }
    if (!events)
        return 0;
    io->events = events;
    if (loop_add(io))
        return -1;
    ch->registered |= bit;
    return 0;
}
static void write_input(struct ssh_chan *ch, struct ssh_slice *data)
{
    while (data->n && ch->input.fd >= 0) {
        ssize_t n = write(ch->input.fd, data->p, data->n);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return;
        if (n <= 0) {
            /* tailssh sshSession.run closes stdin and hangs up the shared PTY. */
            close_io(ch, ch->pty ? &ch->output : &ch->input);
            break;
        }
        data->p += n;
        data->n -= (size_t)n;
        ch->consumed += (uint32_t)n;
    }
    data->n = 0;
}
int ssh_child_input(struct ssh_chan *ch)
{
    if (ch->early_n) {
        struct ssh_slice data = {ch->early + ch->early_sent, ch->early_n - ch->early_sent};
        write_input(ch, &data);
        ch->early_sent = ch->early_n - (uint32_t)data.n;
        if (!data.n) {
            crypto_wipe(ch->early, ch->early_n);
            ch->early_n = ch->early_sent = 0;
        }
    }
    if (!ch->early_n && ch->conn->channel == ch)
        write_input(ch, &ch->conn->pending);
    return ssh_child_poll(ch);
}
static int read_output(struct ssh_chan *ch, struct loop_fd *io)
{
    struct ssh_conn *c = ch->conn;
    if (c->tx_n || c->phase != SSH_READY || !ch->send_window)
        return 0;
    int extended = io == &ch->error;
    struct ssh_writer w =
        ssh_conn_writer(c, extended ? SSH_MSG_CHANNEL_EXTENDED_DATA : SSH_MSG_CHANNEL_DATA);
    if (ssh_wire_put_u32(&w, ch->remote) || (extended && ssh_wire_put_u32(&w, 1)) ||
        w.cap - w.n < 4)
        return -1;
    size_t n = w.cap - w.n - 4;
    if (n > SSH_CHANNEL_PACKET)
        n = SSH_CHANNEL_PACKET;
    if (n > ch->send_packet)
        n = ch->send_packet;
    if (n > ch->send_window)
        n = ch->send_window;
    ssize_t got = read(io->fd, w.p + w.n + 4, n);
    if (got < 0 && (errno == EAGAIN || errno == EINTR))
        return 0;
    if (got <= 0) {
        close_io(ch, io);
        return 0;
    }
    put_be32(w.p + w.n, (uint32_t)got);
    w.n += 4 + (size_t)got;
    ch->send_window -= (uint32_t)got;
    return ssh_conn_commit(c, &w);
}
static void input_ready(struct loop_fd *io, uint32_t events)
{
    (void)events;
    struct ssh_chan *ch = container_of(io, struct ssh_chan, input);
    if (ssh_child_input(ch))
        ch->conn->closing = 1;
    ssh_conn_wake(ch->conn);
}
/* Readiness on the child's output or error pipe: a PTY's pending input first, as the PTY's
 * one descriptor carries both ways, then the child's bytes, then the child's state. The
 * first step that fails closes the connection and skips the rest. */
static void child_ready(struct ssh_chan *ch, struct loop_fd *io, uint32_t events)
{
    int failed = io == &ch->output && ch->pty && events & EPOLLOUT && ssh_child_input(ch);
    if (!failed)
        failed = read_output(ch, io);
    if (!failed)
        failed = ssh_child_poll(ch);
    if (failed)
        ch->conn->closing = 1;
    ssh_conn_wake(ch->conn);
}
static void output_ready(struct loop_fd *io, uint32_t events)
{
    child_ready(container_of(io, struct ssh_chan, output), io, events);
}
static void error_ready(struct loop_fd *io, uint32_t events)
{
    child_ready(container_of(io, struct ssh_chan, error), io, events);
}
int ssh_child_poll(struct ssh_chan *ch)
{
    struct ssh_conn *c = ch->conn;
    int pending = ch->early_n || (c->channel == ch && c->pending.n);
    if (ch->eof && !ch->pty && ch->input.fd >= 0 && !pending)
        close_io(ch, &ch->input);
    if (ch->phase == SSH_CHAN_OPEN || ch->phase == SSH_CHAN_CLOSED)
        return 0;
    ch->input.cb = input_ready;
    ch->output.cb = output_ready;
    ch->error.cb = error_ready;
    uint32_t input = pending ? EPOLLOUT : 0;
    uint32_t output = !c->tx_n && c->phase == SSH_READY && ch->send_window ? EPOLLIN : 0;
    if ((!ch->pty && watch(ch, &ch->input, input)) ||
        watch(ch, &ch->output, output | (ch->pty ? input : 0)) || watch(ch, &ch->error, output))
        return -1;
    return 0;
}
