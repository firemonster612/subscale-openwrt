/* SSH listeners on conn with private kernel ports, and a fixed connection pool. */
#ifndef SUBSCALE_SSH_SERVER_H
#define SUBSCALE_SSH_SERVER_H
#include "prefs/ipn_prefs.h"
struct netmap;

enum {
    SSH_CONNECTIONS = 5,
    SSH_LISTENERS = 8
};
/* struct ipn_service's rows. Init after conn_init; userspace listeners use lwIP. */
/* Keep the state paths borrowed for the daemon lifetime. */
void ssh_server_init(const char *statedir, const char *state);
/* Call after engine_reconfig installed self's addresses. NULL shuts down SSH.
 * The published map is borrowed until the next reconfiguration. */
int ssh_server_reconfig(const struct netmap *map, const struct ipn_prefs *prefs);
struct json_w;
void ssh_server_hostinfo(struct json_w *w, const struct ipn_prefs *prefs);
/* At shutdown, wait for session children killed when SSH was reconfigured off. */
#ifndef UTS_OMIT_SSH
void ssh_server_reap_children(void);
void ssh_server_check_selinux(void);
#else
static inline void ssh_server_reap_children(void)
{
}
static inline void ssh_server_check_selinux(void)
{
}
#endif
#endif
