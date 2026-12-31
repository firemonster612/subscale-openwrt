/* Own SSH listeners on conn; publish private kernel ports for TUN-mode rewriting. */
#include "ssh/ssh_server.h"
#include "base/feature.h"
#include "base/flag_env.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "engine/engine_ssh.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "os/hostinfo.h"
#include "prefs/ipn_prefs.h"
#include "ssh/ssh_hostkey.h"
#include "ssh/ssh_internal.h"
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static struct conn_listener ssh_listeners[SSH_LISTENERS];
static const struct netmap *ssh_map;
static const char *ssh_statedir, *ssh_state_path;

const struct netmap *ssh_server_map(void)
{
    return ssh_map;
}
static uint16_t listener_port(const struct netaddr *ip)
{
    if (conn_userspace())
        return 0;
    for (unsigned i = 0; i < SSH_LISTENERS; i++) {
        const struct conn_listener *l = &ssh_listeners[i];
        if (conn_listening(l) && ip->family == l->addr.family && !memcmp(ip->ip, l->addr.ip, 16))
            return l->addr.port;
    }
    return 0;
}
void ssh_server_init(const char *statedir, const char *state)
{
    ssh_knobs_init();
    ssh_statedir = statedir;
    ssh_state_path = state;
    (void)signal(SIGPIPE, SIG_IGN);
    engine_ssh_hook(listener_port);
}
static void init_hostkeys(void)
{
    if (!ssh_state_path)
        return;
    ssh_hostkey_init(ssh_statedir, ssh_state_path);
    ssh_state_path = NULL;
}
static struct conn *ssh_accept(struct conn_listener *l, const struct netaddr *peer)
{
    init_hostkeys();
    metric_inc(SSH_CONNECTION);
    struct netaddr dst = l->addr;
    dst.port = 22;
    ssh_server_check_selinux();
    return ssh_conn_accept(peer, &dst);
}
static void selinux_result(int enforcing)
{
    health_set_if(HEALTH_SSH_SELINUX, enforcing);
}
void ssh_server_check_selinux(void)
{
    if (UTS_HAS_HEALTH)
        hostinfo_selinux_probe(selinux_result);
}
static int bind_listener(struct conn_listener *l)
{
    if (!netaddr_is_tailscale(&l->addr))
        return -1;
    l->mode = conn_userspace() ? CONN_LISTEN_NETSTACK : CONN_LISTEN_HOST;
    l->addr.port = conn_userspace() ? 22 : 0;
    l->accept = ssh_accept;
    if (!conn_listen(l))
        return 0;
    log_printf("ssh: bind: %s", go_errno_text(errno));
    return -1;
}
static const struct conn_listener_set ssh_set = {ssh_listeners, SSH_LISTENERS, bind_listener};
/* The prefs ask for the SSH server and the administrator has not switched it off. */
static int ssh_enabled(const struct ipn_prefs *prefs)
{
    return prefs && prefs->run_ssh && !flag_env_bool("TS_DISABLE_SSH_SERVER");
}
int ssh_server_reconfig(const struct netmap *map, const struct ipn_prefs *prefs)
{
    if (!ssh_enabled(prefs)) {
        map = NULL;
        if (UTS_HAS_HEALTH)
            hostinfo_selinux_probe(NULL);
        health_clear(HEALTH_SSH_SELINUX);
    }
    if (!map && !ssh_map)
        return 0;
    ssh_map = map;
    (void)conn_listen_self(&ssh_set, map);
    if (!map)
        ssh_conn_close_all();
    else
        ssh_conn_recheck_all();
    return 0;
}
void ssh_server_hostinfo(struct json_w *w, const struct ipn_prefs *prefs)
{
    if (!ssh_enabled(prefs))
        return;
    init_hostkeys();
    if (ssh_hostkey_write(w))
        log_printf("ipn: unable to get SSH host keys");
}
