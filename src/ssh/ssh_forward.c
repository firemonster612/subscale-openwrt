/* Apply live SSH policy and manage TCP and agent forwarding requests and listeners.
 * Follows Tailscale v1.104.7 ssh/tailssh, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/hex.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/path.h"
#include "base/random.h"
#include "base/sock.h"
#include "conn/conn.h"
#include "metrics/metrics.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_forward_internal.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_policy.h"
#include "ssh/ssh_session_internal.h"
#include <errno.h>
#include <pwd.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

enum {
    OPEN_PROHIBITED = 1,
    OPEN_CONNECTION_FAILED = 2
};

static int allowed(struct ssh_conn *c, enum ssh_forward_permission permission)
{
    return !ssh_knobs()->disable_forwarding && (c->forwarding & permission) &&
        ssh_access_recheck(c);
}
static int name_copy(char out[SSH_FORWARD_NAME], struct ssh_slice name)
{
    if (name.n >= SSH_FORWARD_NAME || memchr(name.p, 0, name.n))
        return -1;
    memcpy(out, name.p, name.n);
    out[name.n] = 0;
    return 0;
}
static int below(const char *path, const char *root)
{
    size_t n = strlen(root);
    return n > 1 && !strncmp(path, root, n) && path[n] == '/';
}
static int clean_unix_path(const struct ssh_conn *c, char *path)
{
    if (*path != '/')
        return -1;
    path_clean(path);
    if (strlen(path) + 1 >= SOCK_UNIX_PATH_MAX)
        return -1;
    char runtime[32];
    fmt(runtime, sizeof runtime, "/run/user/%u", (unsigned)c->grant.uid);
    if (below(path, "/tmp") || below(path, runtime))
        return 0;
    struct passwd user;
    char scratch[SSH_USER_SCRATCH];
    if (ssh_user_lookup(c->grant.local_user, &user, scratch) || user.pw_uid != c->grant.uid ||
        user.pw_gid != c->grant.gid || strcmp(user.pw_name, c->grant.account) != 0 || !*user.pw_dir)
        return -1;
    path_clean(user.pw_dir);
    return below(path, user.pw_dir) ? 0 : -1;
}
static int direct_destination(struct ssh_slice body, char name[SSH_FORWARD_NAME], uint32_t *port,
                              int unix_socket)
{
    struct ssh_slice address, origin;
    uint32_t origin_port;
    return ssh_wire_string(&body, &address) || (!unix_socket && ssh_wire_u32(&body, port)) ||
        ssh_wire_string(&body, &origin) || ssh_wire_u32(&body, &origin_port) || body.n ||
        name_copy(name, address);
}
int ssh_forward_direct(struct ssh_conn *c, struct ssh_slice type, struct ssh_slice body)
{
    uint32_t remote, window, packet, port = 0;
    if (ssh_wire_u32(&body, &remote) || ssh_wire_u32(&body, &window) ||
        ssh_wire_u32(&body, &packet))
        return -1;
    int unix_socket = ssh_wire_is(type, "direct-streamlocal@openssh.com");
    if (!unix_socket && !ssh_wire_is(type, "direct-tcpip"))
        return ssh_chan_open_failure(c, remote, SSH_OPEN_UNKNOWN_CHANNEL_TYPE,
                                     "unsupported channel type");
    if (!packet || packet > (1u << 31))
        return -1;
    struct ssh_forward_job *job = &c->forward_job;
    /* One job at a time: a rekey lets requests through while one runs. */
    if (job->kind)
        return ssh_chan_open_failure(c, remote, SSH_OPEN_RESOURCE_SHORTAGE,
                                     "forward limit reached");
    if (direct_destination(body, job->name, &port, unix_socket))
        return ssh_chan_open_failure(c, remote, OPEN_CONNECTION_FAILED,
                                     "error parsing forward data");
    if (!unix_socket && (!port || port > UINT16_MAX))
        return ssh_chan_open_failure(c, remote, OPEN_CONNECTION_FAILED,
                                     "destination port must be between 1 and 65535");
    if (!allowed(c, SSH_FORWARD_LOCAL))
        return ssh_chan_open_failure(c, remote, OPEN_PROHIBITED, "port forwarding is disabled");
    metric_inc(SSH_FORWARD_LOCAL_REQUESTS);
    if (unix_socket && clean_unix_path(c, job->name))
        return ssh_chan_open_failure(c, remote, OPEN_PROHIBITED,
                                     "unix forwarding path is not allowed");
    struct ssh_forward *f = ssh_forward_alloc(c);
    if (!f)
        return ssh_chan_open_failure(c, remote, SSH_OPEN_RESOURCE_SHORTAGE,
                                     "forward limit reached");
    f->remote = remote;
    f->send_window = window;
    f->send_packet = packet;
    job->channel = f;
    job->kind = unix_socket ? SSH_FWD_UNIX_DIAL : SSH_FWD_TCP_DIAL;
    job->port = (uint16_t)port;
    if (!ssh_forward_job_start(c))
        return 0;
    ssh_forward_job_close(job);
    ssh_forward_drop(f);
    return ssh_chan_open_failure(c, remote, OPEN_CONNECTION_FAILED, "cannot start forwarding dial");
}
static void listener_close(struct ssh_forward_listener *l)
{
    loop_close(&l->io);
    if (l->kind == SSH_FWD_AGENT)
        ssh_forward_agent_unlink(l->name);
    l->kind = SSH_FWD_UNUSED;
}
static struct ssh_forward_listener *listener_alloc(struct ssh_conn *c)
{
    for (unsigned i = 0; i < SSH_FORWARD_LISTENERS; i++) {
        struct ssh_forward_listener *l = &c->forward_listeners[i];
        if (!l->kind) {
            *l = (struct ssh_forward_listener){.owner = c, .io = {.fd = -1}};
            return l;
        }
    }
    return NULL;
}
static int listener_accept(struct ssh_forward_listener *l)
{
    struct ssh_conn *c = l->owner;
    if (l->agent && (l->agent->phase != SSH_CHAN_STARTED || !l->agent->pgid || l->agent->sftp))
        return 0;
    struct ssh_forward *f = ssh_forward_alloc(c);
    if (!f)
        return 0;
    union sockaddr_inet peer = {0};
    int tcp = l->kind == SSH_FWD_TCP_LISTEN;
    int fd = tcp ? sock_tcp_accept(l->io.fd, &peer)
                 : accept4(l->io.fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0 || ssh_forward_attach(f, fd)) {
        ssh_forward_drop(f);
        return 0;
    }
    struct netaddr origin = tcp ? netaddr_from_sockaddr(&peer) : (struct netaddr){0};
    netaddr_unmap(&origin);
    return ssh_forward_offer(f, l, &origin);
}
static void listener_ready(struct loop_fd *io, uint32_t events)
{
    (void)events;
    struct ssh_forward_listener *l = container_of(io, struct ssh_forward_listener, io);
    ssh_conn_wake(l->owner);
}
static int store_listener(struct ssh_forward_job *job)
{
    struct ssh_forward_listener *l = job->listener;
    if (job->kind == SSH_FWD_TCP_LISTEN) {
        union sockaddr_inet addr;
        socklen_t len = sizeof addr;
        if (getsockname(job->result, &addr.sa, &len))
            return -1;
        l->port = netaddr_from_sockaddr(&addr).port;
    }
    l->io = (struct loop_fd){.fd = job->result, .events = EPOLLIN | EPOLLET, .cb = listener_ready};
    if (loop_add(&l->io))
        return -1;
    l->kind = job->kind;
    job->result = -1;
    return 0;
}
static int global_reply(struct ssh_conn *c, int want, int ok, const uint16_t *port)
{
    if (!want)
        return 0;
    struct ssh_writer w =
        ssh_conn_writer(c, ok ? SSH_MSG_REQUEST_SUCCESS : SSH_MSG_REQUEST_FAILURE);
    return (port && ssh_wire_put_u32(&w, *port)) || ssh_conn_commit(c, &w) ? -1 : 0;
}
static int forward_bind_allowed(const char *host)
{
    if (ssh_knobs()->gateway_ports || !*host || !strcmp(host, "localhost"))
        return 1;
    struct netaddr addr;
    if (netaddr_parse(&addr, host))
        return 0;
    netaddr_unmap(&addr);
    return netaddr_is_loopback(&addr);
}
static int forward_listen(struct ssh_conn *c, struct ssh_slice host, uint32_t port, int want,
                          enum ssh_forward_kind kind)
{
    struct ssh_forward_job *job = &c->forward_job;
    if (job->kind || name_copy(job->name, host) || !allowed(c, SSH_FORWARD_REMOTE))
        return global_reply(c, want, 0, NULL);
    metric_inc(SSH_FORWARD_REMOTE_REQUESTS);
    struct ssh_forward_listener *l = listener_alloc(c);
    if (!l)
        return global_reply(c, want, 0, NULL);
    memcpy(l->name, job->name, host.n + 1);
    if (kind == SSH_FWD_UNIX_LISTEN ? clean_unix_path(c, job->name)
                                    : !forward_bind_allowed(job->name))
        return global_reply(c, want, 0, NULL);
    if (kind == SSH_FWD_TCP_LISTEN && !host.n && !ssh_knobs()->gateway_ports)
        memcpy(job->name, "127.0.0.1", sizeof "127.0.0.1");
    job->listener = l;
    job->kind = kind;
    job->port = (uint16_t)port;
    job->want_reply = (uint8_t)want;
    if (!ssh_forward_job_start(c))
        return 0;
    ssh_forward_job_close(job);
    return global_reply(c, want, 0, NULL);
}
int ssh_forward_request(struct ssh_conn *c, struct ssh_slice body)
{
    struct ssh_slice type, host;
    uint32_t port = 0;
    if (ssh_wire_string(&body, &type) || !body.n)
        return -1;
    int want = *body.p++;
    body.n--;
    int cancel_unix = ssh_wire_is(type, "cancel-streamlocal-forward@openssh.com");
    int cancel_tcp = ssh_wire_is(type, "cancel-tcpip-forward");
    int unix_socket = cancel_unix || ssh_wire_is(type, "streamlocal-forward@openssh.com");
    if ((!unix_socket && !cancel_tcp && !ssh_wire_is(type, "tcpip-forward")) ||
        ssh_wire_string(&body, &host) || (!unix_socket && ssh_wire_u32(&body, &port)) || body.n ||
        port > UINT16_MAX)
        return global_reply(c, want, 0, NULL);
    enum ssh_forward_kind kind = unix_socket ? SSH_FWD_UNIX_LISTEN : SSH_FWD_TCP_LISTEN;
    if (!cancel_unix && !cancel_tcp)
        return forward_listen(c, host, port, want, kind);
    for (unsigned i = 0; i < SSH_FORWARD_LISTENERS; i++) {
        struct ssh_forward_listener *l = &c->forward_listeners[i];
        if (l->kind == kind && l->port == port && strlen(l->name) == host.n &&
            !memcmp(l->name, host.p, host.n))
            listener_close(l);
    }
    return global_reply(c, want, 1, NULL);
}
static int finish_job(struct ssh_conn *c)
{
    struct ssh_forward_job *job = &c->forward_job;
    int ret = 0;
    if (job->kind == SSH_FWD_TCP_DIAL || job->kind == SSH_FWD_UNIX_DIAL) {
        struct ssh_forward *f = job->channel;
        int fd = job->result;
        job->result = -1;
        int error = job->error;
        if (fd >= 0 && !ssh_forward_attach(f, fd)) {
            f->relay = job->pid;
            job->pid = 0;
            ret = ssh_forward_confirm(f);
        } else {
            ssh_forward_drop(f);
            ret = ssh_chan_open_failure(c, f->remote, OPEN_CONNECTION_FAILED,
                                        go_errno_text(fd < 0 ? error : errno));
        }
    } else {
        int ok = job->result >= 0 && !store_listener(job);
        if (job->kind != SSH_FWD_AGENT)
            ret = global_reply(c, job->want_reply, ok,
                               ok && job->kind == SSH_FWD_TCP_LISTEN ? &job->listener->port : NULL);
    }
    ssh_forward_job_close(job);
    return ret;
}
int ssh_forward_pump(struct ssh_conn *c)
{
    if (c->phase != SSH_READY || c->tx_n || c->revoked)
        return 0;
    if (c->forward_job.kind && c->forward_job.ready && finish_job(c))
        return -1;
    for (unsigned i = 0; i < SSH_FORWARDS && !c->tx_n; i++)
        if (c->forwards[i].phase != SSH_FWD_FREE && ssh_forward_stream_pump(&c->forwards[i]))
            return -1;
    for (unsigned i = 0; i < SSH_FORWARD_LISTENERS && !c->tx_n; i++)
        if (c->forward_listeners[i].kind && listener_accept(&c->forward_listeners[i]))
            return -1;
    return 0;
}
const char *ssh_forward_agent_path(const struct ssh_chan *ch)
{
    const struct ssh_conn *c = ch->conn;
    for (unsigned i = 0; i < SSH_FORWARD_LISTENERS; i++)
        if (c->forward_listeners[i].kind == SSH_FWD_AGENT && c->forward_listeners[i].agent == ch)
            return c->forward_listeners[i].name;
    return NULL;
}
void ssh_forward_agent_request(struct ssh_chan *ch)
{
    struct ssh_conn *c = ch->conn;
    if (c->forward_job.kind || ssh_forward_agent_path(ch) || !allowed(c, SSH_FORWARD_AGENT))
        return;
    struct ssh_forward_listener *l = listener_alloc(c);
    if (!l)
        return;
    const char prefix[] = "/tmp/auth-agent.";
    uint8_t random[10];
    random_bytes(random, sizeof random);
    memcpy(l->name, prefix, sizeof prefix - 1);
    hex_encode(l->name + sizeof prefix - 1, random, sizeof random);
    memcpy(l->name + sizeof prefix - 1 + 2 * sizeof random, "/agent.sock", sizeof "/agent.sock");
    l->agent = ch;
    struct ssh_forward_job *job = &c->forward_job;
    memcpy(job->name, l->name, strlen(l->name) + 1);
    job->listener = l;
    job->kind = SSH_FWD_AGENT;
    if (ssh_forward_job_start(c))
        ssh_forward_job_close(job);
}
void ssh_forward_agent_close(struct ssh_chan *ch)
{
    struct ssh_conn *c = ch->conn;
    for (unsigned i = 0; i < SSH_FORWARD_LISTENERS; i++) {
        struct ssh_forward_listener *l = &c->forward_listeners[i];
        if (l->kind == SSH_FWD_AGENT && l->agent == ch)
            listener_close(l);
    }
    for (unsigned i = 0; i < SSH_FORWARDS; i++) {
        struct ssh_forward *f = &c->forwards[i];
        if (f->phase != SSH_FWD_FREE && f->agent == ch) {
            conn_close(&f->stream);
            f->agent = NULL;
            f->local_eof = f->received_eof = 1;
        }
    }
}
void ssh_forward_close_all(struct ssh_conn *c)
{
    ssh_forward_job_close(&c->forward_job);
    for (unsigned i = 0; i < SSH_FORWARD_LISTENERS; i++)
        if (c->forward_listeners[i].kind)
            listener_close(&c->forward_listeners[i]);
    for (unsigned i = 0; i < SSH_FORWARDS; i++)
        if (c->forwards[i].phase != SSH_FWD_FREE)
            ssh_forward_drop(&c->forwards[i]);
    c->pending_forward = NULL;
}
