/* Bounded asynchronous DNS, with hosts-file and numeric-address shortcuts. */
#ifndef SUBSCALE_RESOLVE_H
#define SUBSCALE_RESOLVE_H
#include "base/resolve_result.h" // IWYU pragma: export
enum {
    RESOLVE_QUERIES = 4 /* concurrent DNS queries */
};
typedef void (*resolve_cb)(void *ctx, int error, const struct resolve_result *result);
/* Select borrowed paths for lazy loading; NULL selects /etc defaults.
 * Call only with no queries active. Paths remain in use until replaced. */
void resolve_set_paths(const char *resolv_path, const char *hosts_path);
/* Call after loop_init, with no queries active. NULL paths select /etc defaults.
 * Paths are borrowed until replaced. resolv.conf is read as resolv_conf_current says;
 * active queries retain their configuration. A trailing dot disables search domains. */
int resolve_init(const char *resolv_path, const char *hosts_path);
/* At most RESOLVE_QUERIES concurrent queries. Returns -1/errno if not accepted; otherwise
 * callback fires once, possibly before return for literals/hosts. Results are
 * borrowed only during callback. Errors are errno values: ENOENT for NXDOMAIN
 * or no addresses, EMSGSIZE for truncation, EPROTO for malformed DNS. */
int resolve_start(const char *name, resolve_cb cb, void *ctx);
/* Formats Go's lookup error. server may be NULL when no DNS server was involved. */
void resolve_format_error(char *out, size_t cap, const char *name, int error,
                          const struct netaddr *server);
/* Stops every pending query started with ctx; their callbacks never fire. */
void resolve_cancel(void *ctx);
#endif
