/* Parse session requests and apply the authenticated policy before launching a child. */
#include "base/feature.h"
#include "base/fmt.h"
#include "base/log.h"
#include "metrics/metrics.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_forward_internal.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_policy.h"
#include "ssh/ssh_session_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int environment(struct ssh_chan *ch, struct ssh_slice body)
{
    struct ssh_slice key, value;
    if (ch->phase != SSH_CHAN_OPEN || ch->env_count >= SSH_SESSION_ENV_REQUESTS ||
        ssh_wire_string(&body, &key) || ssh_wire_string(&body, &value) || body.n)
        return 0;
    ch->env_count++;
    if (key.n + value.n + 2 > sizeof ch->env - ch->env_n)
        return 0;
    char *pair = ch->env + ch->env_n;
    memcpy(pair, key.p, key.n);
    pair[key.n] = '=';
    memcpy(pair + key.n + 1, value.p, value.n);
    size_t n = key.n + value.n + 1;
    pair[n] = 0;
    struct ssh_conn *c = ch->conn;
    if (ssh_env_default(pair, n) ||
        (ssh_access_env() &&
         ssh_env_accept(c->grant.accept_env, c->grant.accept_env_n, pair, n) == 1))
        ch->env_n += (uint16_t)(n + 1);
    return 1;
}
static int reply(struct ssh_chan *ch, int want, int ok)
{
    return want ? ssh_chan_message(ch, ok ? SSH_MSG_CHANNEL_SUCCESS : SSH_MSG_CHANNEL_FAILURE) : 0;
}
int ssh_session_request(struct ssh_chan *ch, struct ssh_slice body)
{
    struct ssh_slice name, command = {0};
    if (ssh_wire_string(&body, &name) || !body.n)
        return -1;
    int want = *body.p++;
    body.n--;
    if (ssh_wire_is(name, "signal"))
        return 0;
    if (ssh_wire_is(name, "env"))
        return reply(ch, want, environment(ch, body));
    if (ssh_wire_is(name, "pty-req"))
        return reply(ch, want, ch->phase == SSH_CHAN_OPEN && !ch->pty && !ssh_child_pty(ch, body));
    if (ssh_wire_is(name, "window-change"))
        return reply(ch, want, ch->pty && !ssh_child_resize(ch, body));
    if (ssh_wire_is(name, "auth-agent-req@openssh.com")) {
#ifndef UTS_NO_SSH_EXTRAS
        if (ch->phase == SSH_CHAN_OPEN)
            ssh_forward_agent_request(ch);
#endif
        /* gliderssh acknowledges the request even when policy prevents forwarding. */
        return reply(ch, want, 1);
    }
    int shell = ssh_wire_is(name, "shell"), subsystem = 0;
#ifndef UTS_NO_SSH_EXTRAS
    subsystem = ssh_wire_is(name, "subsystem");
#endif
    if (ch->phase != SSH_CHAN_OPEN || (!shell && !subsystem && !ssh_wire_is(name, "exec")) ||
        (!shell &&
         (ssh_wire_string(&body, &command) || body.n || memchr(command.p, 0, command.n))) ||
        (subsystem && !ssh_wire_is(command, "sftp")))
        return reply(ch, want, 0);
    if (reply(ch, want, 1))
        return -1;
    ssh_chan_enter(ch, SSH_CHAN_STARTED);
    if (!ssh_access_recheck(ch->conn))
        return 0;
#ifndef UTS_NO_SSH_EXTRAS
    ch->sftp = (uint8_t)subsystem;
    if (ch->sftp && ssh_knobs()->disable_sftp) {
        if (ssh_chan_text(ch, 1, "sftp disabled\r\n"))
            return -1;
        ssh_chan_exit(ch, 1);
        return 0;
    }
    if (ch->sftp) {
        ssh_forward_agent_close(ch);
        metric_inc(SSH_SFTP);
    }
#endif
    if (UTS_HAS_CLIENTMETRICS) {
        ch->running = 1;
        metric_inc(SSH_SESSIONS);
    }
    ssh_log_id(ch->id, "sess-");
    log_printf("%s: starting session: %s", ch->conn->id, ch->id);
    if (ch->conn->recorders) {
        char message[260];
        fmt(message, sizeof message, "%s\r\n", ch->conn->recording_message);
        if (ssh_chan_text(ch, subsystem, message))
            return -1;
        ssh_child_close(ch);
        ssh_chan_exit(ch, 254);
        return 0;
    }
    int failed = ssh_child_start(ch, shell || subsystem ? NULL : &command);
    if (failed < 0 && ssh_chan_text(ch, 0, "can't switch user\r\n"))
        return -1;
    if (failed) {
        ssh_child_close(ch);
        ssh_chan_exit(ch, failed < 0 ? 255 : 1);
    }
    return 0;
}
