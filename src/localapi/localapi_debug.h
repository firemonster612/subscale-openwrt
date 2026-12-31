/* Component debug logging through LocalAPI and c2n. */
#ifndef SUBSCALE_LOCALAPI_DEBUG_H
#define SUBSCALE_LOCALAPI_DEBUG_H
#include <stddef.h>

void localapi_debug_component_log(const char *name, const char *secs, char *error, size_t cap);
#endif
