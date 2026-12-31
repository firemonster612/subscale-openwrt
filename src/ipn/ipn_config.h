/* Declarative alpha0 configuration. */
#ifndef SUBSCALE_IPN_CONFIG_H
#define SUBSCALE_IPN_CONFIG_H
#include <stddef.h>

/* Call after ipn_init and before ipn_start. Returns NULL or a logged startup error. */
const char *ipn_configure(const char *path);
/* Returns 1 on reload, 0 outside declarative mode, -1 on failure. */
int ipn_config_reload(void);
/* The reference's refusal of a change while a locked config file is in force, or NULL. */
const char *ipn_config_lock_error(void);
/* Whether the daemon runs from a config file (LocalBackend.conf != nil). */
int ipn_config_active(void);
/* AuthKey from alpha0, or NULL. Borrowed until the next config load. */
const char *ipn_config_authkey(void);
#endif
