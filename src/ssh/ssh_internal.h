/* Connection state and contracts shared only by SSH's I/O, transport and auth owners. */
#ifndef SUBSCALE_SSH_INTERNAL_H
#define SUBSCALE_SSH_INTERNAL_H
#include "base/gotime.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "crypto/crypto.h"
#include "proto/ssh_kex.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_forward_internal.h"
#include "ssh/ssh_policy.h"
#include "ssh/ssh_server.h"
#include "ssh/ssh_session_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define SSH_VERSION "SSH-2.0-Tailscale"
enum {
    SSH_KEXINIT_MAX = 512,
    SSH_FRAME_MAX = SSH_PACKET_MAX + SSH_PACKET_OVERHEAD,
    /* tailssh's holdDelegateGrace: the grace while a HoldAndDelegate fetch runs. */
    SSH_HOLD_DELEGATE_GRACE_MS = 35 * 60 * 1000,
    /* How long a client has to send its version line, much shorter than login grace (the
     * reference's only bound on it) so stalled clients cannot hold the connection pool:
     * clients send it at once, and 30 s outlasts five TCP retransmissions. */
    SSH_VERSION_WAIT_MS = 30 * 1000,
    /* x/crypto/ssh's authentication limits: failed methods, and requests of any kind. */
    SSH_AUTH_FAILURES_MAX = 6,
    SSH_AUTH_ATTEMPTS_MAX = 128,
    /* RFC 4253 section 11.1's disconnect reason, and RFC 4254 section 5.1's open-failure
     * reasons. */
    SSH_DISCONNECT_PROTOCOL_ERROR = 2,
    SSH_OPEN_UNKNOWN_CHANNEL_TYPE = 3,
    SSH_OPEN_RESOURCE_SHORTAGE = 4
};
/* tailssh's TS_SSH_* knobs as SSH read them at start-up, in loop milliseconds. */
struct ssh_knobs {
    /* How long a connection has to authenticate, and how long it may go with no byte read
     * or written (0: no limit). */
    uint64_t login_grace_ms, idle_ms;
    /* How long an exited child's output may drain, and how long a hung-up child has after
     * SIGHUP before SIGKILL. */
    uint64_t drain_ms, hangup_ms;
    /* TAILSCALE_SSH_DEFAULT_PATH, the template for a session's PATH, or NULL. */
    const char *default_path;
    /* A session that asked for a PTY ends with exit status 1 instead of starting. */
    uint8_t disable_pty;
#ifndef UTS_NO_SSH_EXTRAS
    uint8_t disable_sftp, disable_forwarding, gateway_ports;
#endif
};
/* Read the knobs; an invalid boolean or envknob duration logs and exits 1, as tailscaled
 * does at start-up. */
void ssh_knobs_init(void);
const struct ssh_knobs *ssh_knobs(void);
enum ssh_phase {
    SSH_VERSION_EXCHANGE,
    SSH_KEXINIT,
    SSH_ECDH,
    SSH_NEWKEYS,
    SSH_READY
};
/* How far user authentication has come; each stage follows the one before it, and a
 * delegated hold returns to taking requests or ends in done. */
enum ssh_auth_stage {
    SSH_AUTH_SERVICE,  /* waiting for the client to ask for ssh-userauth */
    SSH_AUTH_REQUESTS, /* taking userauth requests */
    SSH_AUTH_HELD,     /* a holdAndDelegate action waits for control's next action */
    SSH_AUTH_DONE      /* authenticated: connection-layer packets flow */
};
/* What the policy granted when the connection authenticated, kept for its sessions and
 * compared by each recheck. */
struct ssh_grant {
    char local_user[256];
    char account[256];
    struct gotime expires;
    /* The latched rule's acceptEnv JSON array, also used to detect narrowing. */
    char accept_env[SSH_ACCEPT_ENV];
    uint16_t accept_env_n;
    uint8_t accept;
    uid_t uid;
    gid_t gid;
    gid_t groups[32];
    uint8_t group_count;
    uint8_t recording_hash[32];
};
struct ssh_conn {
    /* Bytes since the last key exchange, and the loop_now when accept started the
     * connection. */
    uint64_t read_bytes, write_bytes, accepted;
    size_t rx_n, rx_need, tx_n, tx_sent;
    struct conn conn;
    struct loop_timer grace, expiry, idle;
    struct ssh_wire in, out;
    crypto_sha256_ctx exchange;
    struct ssh_grant grant;
    enum ssh_phase phase;
    enum ssh_auth_stage auth;
    struct ssh_kex_choice kex;
    struct netaddr src, dst;
    uint8_t established, closing, password_only, password_pending, failures, attempts, dispatching,
        revoked;
    uint8_t session[32], next_in[64], cookie[16];
    uint8_t public_key_hash[32], public_key_cached;
    uint16_t public_offer_n;
    struct ssh_chan *channel;
    struct ssh_slice pending;
    struct ssh_chan channels[SSH_SESSIONS];
#ifndef UTS_NO_SSH_EXTRAS
    struct ssh_forward *pending_forward;
    struct ssh_forward forwards[SSH_FORWARDS];
    struct ssh_forward_listener forward_listeners[SSH_FORWARD_LISTENERS];
    struct ssh_forward_job forward_job;
#endif
    int64_t duration_ns;
    /* tailssh's connID ("ssh-conn-..."), made when the connection starts: its log lines'
     * prefix. */
    char id[SSH_LOG_ID];
    uint8_t recorders, final_recorders;
#ifndef UTS_NO_SSH_EXTRAS
    uint8_t forwarding;
#endif
    char recording_message[256];
    char version[254], user[256];
    /* Last, so a reset clears every member before it and leaves these pages untouched.
     * Its alignment puts the struct's tail padding inside it, so a member added after it
     * fails the assert below. */
    struct ssh_conn_io {
        _Alignas(16) uint8_t rx[SSH_FRAME_MAX];
        uint8_t tx[SSH_FRAME_MAX];
        uint8_t early[SSH_SESSIONS][SSH_CHANNEL_WINDOW];
    } io;
};
_Static_assert(offsetof(struct ssh_conn, io) + sizeof(struct ssh_conn_io) ==
                   sizeof(struct ssh_conn),
               "io is struct ssh_conn's last member, which its resets leave alone");
const struct netmap *ssh_server_map(void);
/* Clear c for a new connection from src to dst, before accept wires it to conn's I/O. */
void ssh_conn_reset(struct ssh_conn *c, const struct netaddr *src, const struct netaddr *dst);
/* A fresh connection for conn's accept. A full pool closes an unauthenticated connection
 * to make room, and returns NULL when every connection has authenticated. */
struct conn *ssh_conn_accept(const struct netaddr *src, const struct netaddr *dst);
void ssh_conn_close_all(void);
/* Writer borrows free tx space; commit seals one packet and appends it.
 * Payload starts at writer.p[0]. Never nest writers on the same connection. */
struct ssh_writer ssh_conn_writer(struct ssh_conn *c, uint8_t message);
int ssh_conn_commit(struct ssh_conn *c, const struct ssh_writer *w);
void ssh_conn_wake(struct ssh_conn *c);
int ssh_conn_disconnect(struct ssh_conn *c, uint32_t reason, const char *message);
int ssh_conn_text(struct ssh_writer *w, const char *text);
int ssh_chan_open_failure(struct ssh_conn *c, uint32_t remote, uint32_t reason, const char *text);
int ssh_transport_start(struct ssh_conn *c);
int ssh_transport_rekey(struct ssh_conn *c);
int ssh_transport_packet(struct ssh_conn *c, struct ssh_slice packet);
int ssh_auth_packet(struct ssh_conn *c, struct ssh_slice packet);
int ssh_auth_flush(struct ssh_conn *c);
const char *ssh_publickey_algorithms(void);
/* -1 closes a malformed/invalid-signature request, 0 rejects an unsupported key,
 * 1 has a parsed offer or a verified signature. */
int ssh_publickey_read(struct ssh_conn *c, struct ssh_slice packet, struct ssh_slice body,
                       struct ssh_slice *key_blob, struct ssh_slice *offer);
int ssh_access_evaluate(struct ssh_conn *c, const char *user, struct ssh_policy_result *result);
struct passwd;
enum {
    SSH_USER_SCRATCH = 4096
};
int ssh_user_lookup(const char *name, struct passwd *entry, char scratch[SSH_USER_SCRATCH]);
/* In a child forked from the daemon, become g's account: 0, or -1 with errno set. */
int ssh_become(const struct ssh_grant *g);
int ssh_access_env(void);
/* The user the policy is asked about: the requested user without a "+password" suffix. */
void ssh_access_policy_user(const struct ssh_conn *c, char out[256]);
int ssh_access_url(struct ssh_conn *c, char *out, size_t cap, const char *url);
/* Keep the grant and canonical account. Returns -1 for a failed account lookup,
 * -2 for group lookup failure, or -3 for an oversized snapshot. */
int ssh_access_latch(struct ssh_conn *c, const struct ssh_policy_result *granted);
int ssh_access_recheck(struct ssh_conn *c);
void ssh_conn_recheck_all(void);
#endif
