/* LocalAPI's DNS diagnostics: the OS resolver configuration, the upstreams for a name and a
 * query through the active MagicDNS resolver. */
#ifndef SUBSCALE_DNS_DEBUG_H
#define SUBSCALE_DNS_DEBUG_H
#include "dns/dns_fwd.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>

#define DNS_OSCONFIG_UNSUPPORTED "getting OS base config is not supported"
/* Writes the OS resolver configuration and returns NULL, or an error string. */
const char *dns_debug_osconfig(struct json_w *w);
/* Returns NULL on admission or an error string. See dns_fwd_start for completion. */
const char *dns_debug_query(const char *name, unsigned type, struct dns_fwd_completion completion);
/* Appends the name's selected upstream resolvers as a JSON array. */
void dns_debug_resolvers(struct json_w *w, const char *name);
void dns_debug_timeout(char *out, size_t cap, const char *name);
#endif
