/* Name lookups in the hosts file, before any DNS query. */
#ifndef SUBSCALE_HOSTS_H
#define SUBSCALE_HOSTS_H
#include "base/resolve_result.h"

/* Selects a borrowed path, or /etc/hosts for NULL. */
void hosts_set_path(const char *path);
/* Adds to r every address the file gives name, as its canonical name or an alias. */
void hosts_lookup(const char *name, struct resolve_result *r);
/* Whether nsswitch.conf restricts host lookups to files. */
int hosts_only(void);
#endif
