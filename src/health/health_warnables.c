/* The Warnable table, generated from the rows in health_ids.h. */
#include "health/health.h"
#include "health/health_ids.h"
#include <stddef.h>
#include <stdint.h>

_Static_assert(sizeof(struct health_args) <= UINT16_MAX, "arg_at is a uint16_t offset");
#define HEALTH_ROW(id, text_, cap, ...) \
    [HEALTH_##id] = {.text = text_, .arg_at = offsetof(struct health_args, id), __VA_ARGS__},
const struct health_warnable health_warnables[HEALTH_COUNT] = {HEALTH_ALL(HEALTH_ROW)};
#undef HEALTH_ROW
