/* The typed JSON values accepted by debug?action=notify. */
#ifndef SUBSCALE_LOCALAPI_DEBUG_NOTIFY_H
#define SUBSCALE_LOCALAPI_DEBUG_NOTIFY_H
#include <stddef.h>
#include <stdint.h>

struct json_w;
void localapi_debug_notify_value(struct json_w *w, const char *member, const char *json, size_t len,
                                 uint64_t mask);
#endif
