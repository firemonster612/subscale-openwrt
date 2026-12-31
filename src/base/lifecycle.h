/* A lifecycle's successor table and the one check its writer function makes before it changes
 * the state. */
#ifndef SUBSCALE_LIFECYCLE_H
#define SUBSCALE_LIFECYCLE_H
#include <stdlib.h>
/* One state's bit in a row of a successor table: successors[s] holds a bit for each state that
 * s may step to, so a table with a row per state is the lifecycle's diagram. Rows are uint16_t,
 * or uint32_t for a lifecycle with more than 16 states. */
#define TO(state) (1u << (state))
/* Aborts unless successors[from] allows the step to `to`: the writer's caller has a bug. */
#define lifecycle_check(successors, from, to) ((successors)[from] >> (to) & 1u ? (void)0 : abort())
#endif
