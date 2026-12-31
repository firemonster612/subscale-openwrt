/* Bounded JSON-file reading shared by startup config and policy snapshots. */
#ifndef SUBSCALE_IPN_CONFIG_INTERNAL_H
#define SUBSCALE_IPN_CONFIG_INTERNAL_H
#include <stddef.h>
/* Reads and validates one file, accepting HuJSON unless omitted. The borrowed
 * text is overwritten by the next read. On failure, returns NULL and sets errno
 * to ENOENT for an unavailable source, or EINVAL for invalid or oversized input. */
const char *ipn_config_read(const char *path, size_t *len);
#define IPN_CONFIG_VM_USER_DATA "vm:user-data"
const char *ipn_config_read_vm(size_t *len);
#endif
