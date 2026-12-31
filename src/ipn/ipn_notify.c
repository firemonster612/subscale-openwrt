/* The backend's IPN bus messages (ipn.Notify), one function per kind, sent to the daemon's
 * notify callback. */
#include "base/gotime.h"
#include "ipn/ipn.h"
#include "ipn/ipn_captive.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_state.h"
#include "netmap/netmap_watch.h"

static void send_notify(struct ipn_notify n)
{
    const struct ipn_cb *cb = ipn_callbacks();
    if (cb && cb->notify)
        cb->notify(&n);
}

#ifndef UTS_OMIT_DRIVE
void ipn_notify_drive(const char *shares)
{
    send_notify((struct ipn_notify){.state = -1, .drive_shares = shares});
}
#endif

void ipn_notify_state(enum ipn_state state)
{
    send_notify((struct ipn_notify){.state = (int)state});
}
void ipn_notify_prefs(const char *err)
{
    send_notify((struct ipn_notify){.state = -1, .prefs = 1, .err_message = err});
}
void ipn_notify_error(const char *err)
{
    send_notify((struct ipn_notify){.state = -1, .err_message = err});
}
void ipn_notify_browse(const char *url)
{
    send_notify((struct ipn_notify){.state = -1, .browse_to_url = url});
}
void ipn_notify_login_finished(void)
{
    send_notify((struct ipn_notify){.state = -1, .login_finished = 1});
}
void ipn_notify_map(const struct netmap *m)
{
    unsigned events = netmap_watch_events(m);
    if (events & NETMAP_WATCH_FULL) {
        send_notify(
            (struct ipn_notify){.state = -1, .self_change = 1, .map_update = NETMAP_WATCH_FULL});
        return;
    }
    if (events & NETMAP_WATCH_USERS)
        send_notify((struct ipn_notify){.state = -1, .map_update = NETMAP_WATCH_USERS});
    if (events & NETMAP_WATCH_PEERS)
        send_notify((struct ipn_notify){.state = -1, .map_update = NETMAP_WATCH_PEERS});
}
void ipn_notify_health(void)
{
    send_notify((struct ipn_notify){.state = -1, .health = 1});
    ipn_captive_health();
}
void ipn_notify_suggested_exit(const char *id)
{
    send_notify((struct ipn_notify){.state = -1, .suggested_exit = id});
}
void ipn_engine_peer_session(const char *id, const char *state, const struct gotime *at)
{
    send_notify((struct ipn_notify){
        .state = -1, .session_peer = id, .session_state = state, .session_at = at});
}
void ipn_notify_engine(void)
{
    send_notify((struct ipn_notify){.state = -1, .engine = 1});
}
