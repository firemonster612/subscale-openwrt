/* Own bounded session state shared by channel requests, child setup and child I/O. */
#ifndef SUBSCALE_SSH_SESSION_INTERNAL_H
#define SUBSCALE_SSH_SESSION_INTERNAL_H
#include "base/loop.h"
#include "proto/ssh_wire.h"
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <termios.h>
enum {
    SSH_SESSIONS = 2,
    SSH_CHANNEL_WINDOW = 65536,
    SSH_CHANNEL_PACKET = 4096,
    SSH_SESSION_ENV = 2048,
    /* env requests a session takes, kept or not. */
    SSH_SESSION_ENV_REQUESTS = 128,
    SSH_ACCEPT_ENV = 4096,
    /* A log ID with its NUL: "ssh-conn-" (the longest prefix), 15 time digits, "-" and ten
     * hex digits. */
    SSH_LOG_ID = 36
};
struct ssh_conn;
/* A session channel's lifecycle; ssh_chan_enter is the only writer, and ssh_chan_successors
 * in ssh_chan.c holds its steps. Shell or exec starts the channel, then the server owes
 * exit-status, EOF and CLOSE in that order (ssh_chan_pump); the client's CLOSE frees it in any
 * phase. unit_ssh_process's lifecycle cases take every step. */
enum ssh_chan_phase {
    SSH_CHAN_FREE,
    /* Taking env and pty requests before a shell or exec. */
    SSH_CHAN_OPEN,
    /* Shell or exec accepted: the access recheck, the child's start, or the child runs. */
    SSH_CHAN_STARTED,
    /* The child exited or never ran: status holds the exit status the client is owed. */
    SSH_CHAN_EXITED,
    SSH_CHAN_STATUS_SENT,
    SSH_CHAN_EOF_SENT,
    /* The server sent CLOSE and waits for the client's. */
    SSH_CHAN_CLOSED
};
struct ssh_chan {
    struct ssh_conn *conn;
    struct loop_fd input, output, error;
    struct loop_timer timer;
    uint8_t *early;
    uint32_t early_n, early_sent;
    pid_t pgid;
    int slave;
    uint32_t remote, send_window, send_packet, recv_window, consumed, status;
    struct winsize size;
    struct termios modes;
    uint16_t env_n, env_count;
    enum ssh_chan_phase phase;
    /* eof: the client sent EOF. registered: ssh_child_io's loop bits. terminating: the
     * session timed out and the child got SIGHUP (ssh_child_io's timeout). */
    uint8_t pty, eof, registered;
    uint8_t terminating : 1, child_slot : 4, running : 1;
#ifndef UTS_NO_SSH_EXTRAS
    uint8_t sftp : 1;
#endif
    /* tailssh's sharedID ("sess-..."), made when the shell or exec starts the session. */
    char id[SSH_LOG_ID];
    char term[64], tty[64], env[SSH_SESSION_ENV];
};
/* Step ch to next; aborts unless ssh_chan_successors allows the step. */
void ssh_chan_enter(struct ssh_chan *ch, enum ssh_chan_phase next);
/* tailssh's connection and session IDs: prefix, the time now as UTC 20060102T150405, "-"
 * and ten random hex digits. */
void ssh_log_id(char out[SSH_LOG_ID], const char *prefix);
int ssh_chan_packet(struct ssh_conn *c, enum ssh_msg message, struct ssh_slice body);
void ssh_chan_close_all(struct ssh_conn *c);
/* Resume output after TCP backpressure or KEX. Input borrows the connection's rx packet. */
int ssh_chan_pump(struct ssh_conn *c);
int ssh_chan_message(struct ssh_chan *ch, uint8_t message);
int ssh_chan_text(struct ssh_chan *ch, int stderr_stream, const char *text);
void ssh_chan_exit(struct ssh_chan *ch, uint32_t status);
int ssh_session_request(struct ssh_chan *ch, struct ssh_slice body);
/* Fork ch's child and start the session's timeout: after the grant's duration the process
 * group named by the child's pid gets SIGHUP, and ssh_knobs' hangup_ms later SIGKILL, so the
 * child starts its own session first. Returns the pid, 0 in the child, or -1 with errno set. */
int ssh_child_fork(struct ssh_chan *ch);
/* Start ch's login shell, or with a command (no NUL inside) the shell's -c command. Returns
 * 0, -1 when the mapped user cannot be switched to, or 1 when the process cannot start:
 * ssh_knobs refuses its PTY, or a PTY, pipe or fork fails. */
int ssh_child_start(struct ssh_chan *ch, const struct ssh_slice *command);
void ssh_child_close(struct ssh_chan *ch);
int ssh_child_poll(struct ssh_chan *ch);
int ssh_child_input(struct ssh_chan *ch);
int ssh_child_pty(struct ssh_chan *ch, struct ssh_slice body);
int ssh_child_resize(struct ssh_chan *ch, struct ssh_slice body);
#endif
