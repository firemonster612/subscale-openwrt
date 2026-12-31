/* Own the bounded SSH forwarding sockets and the credentialed socket creation job. */
#ifndef SUBSCALE_SSH_FORWARD_INTERNAL_H
#define SUBSCALE_SSH_FORWARD_INTERNAL_H
#ifndef UTS_NO_SSH_EXTRAS
#include "base/loop.h"
#include "base/sock.h"
#include "conn/conn.h"
#include "proto/ssh_wire.h"
#include <stdint.h>

enum {
    SSH_FORWARDS = 4,
    SSH_FORWARD_LISTENERS = 4,
    SSH_FORWARD_NAME = 256,
    SSH_FORWARD_WINDOW = 16 * 1024,
};
struct ssh_conn;
struct ssh_chan;
enum ssh_forward_kind {
    SSH_FWD_UNUSED,
    SSH_FWD_TCP_DIAL,
    SSH_FWD_TCP_LISTEN,
    SSH_FWD_UNIX_DIAL,
    SSH_FWD_UNIX_LISTEN,
    SSH_FWD_AGENT,
};
enum ssh_forward_phase {
    SSH_FWD_FREE,
    SSH_FWD_ALLOCATED,
    SSH_FWD_OFFERED,
    SSH_FWD_OPEN,
    SSH_FWD_CLOSING,
};
struct ssh_forward {
    struct conn stream;
    struct ssh_conn *owner;
    struct ssh_chan *agent;
    pid_t relay;
    uint32_t remote, send_window, send_packet, recv_window, consumed;
    enum ssh_forward_phase phase;
    uint8_t received_eof, sent_eof, local_eof;
};
struct ssh_forward_listener {
    struct ssh_conn *owner;
    struct ssh_chan *agent;
    struct loop_fd io;
    enum ssh_forward_kind kind;
    uint16_t port;
    char name[SSH_FORWARD_NAME];
};
struct ssh_forward_job {
    struct loop_fd io;
    struct loop_timer timer;
    struct ssh_forward *channel;
    struct ssh_forward_listener *listener;
    enum ssh_forward_kind kind;
    pid_t pid;
    int result, error;
    uint16_t port;
    uint8_t ready, want_reply;
    char name[SSH_FORWARD_NAME];
};
/* Close a job and reap its helper. A successful result fd is transferred by setting result
 * to -1 before calling this. The parent owns all listener paths received from the helper. */
void ssh_forward_job_close(struct ssh_forward_job *job);
int ssh_forward_job_start(struct ssh_conn *c);
void ssh_forward_agent_unlink(const char *path);
struct ssh_forward *ssh_forward_alloc(struct ssh_conn *c);
void ssh_forward_drop(struct ssh_forward *f);
int ssh_forward_attach(struct ssh_forward *f, int fd);
int ssh_forward_confirm(struct ssh_forward *f);
int ssh_forward_offer(struct ssh_forward *f, const struct ssh_forward_listener *l,
                      const struct netaddr *origin);
int ssh_forward_stream_pump(struct ssh_forward *f);
int ssh_forward_direct(struct ssh_conn *c, struct ssh_slice type, struct ssh_slice body);
int ssh_forward_request(struct ssh_conn *c, struct ssh_slice body);
int ssh_forward_packet(struct ssh_conn *c, uint32_t id, enum ssh_msg message,
                       struct ssh_slice body);
int ssh_forward_pump(struct ssh_conn *c);
void ssh_forward_close_all(struct ssh_conn *c);
void ssh_forward_agent_request(struct ssh_chan *ch);
void ssh_forward_agent_close(struct ssh_chan *ch);
const char *ssh_forward_agent_path(const struct ssh_chan *ch);
#else
struct ssh_conn;
struct ssh_chan;
static inline int ssh_forward_pump(struct ssh_conn *c)
{
    (void)c;
    return 0;
}
static inline void ssh_forward_close_all(struct ssh_conn *c)
{
    (void)c;
}
static inline void ssh_forward_agent_close(struct ssh_chan *ch)
{
    (void)ch;
}
#endif
#endif
