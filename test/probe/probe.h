/* cprobe's dispatch table and the handlers it links. */
#ifndef SUBSCALE_TEST_PROBE_H
#define SUBSCALE_TEST_PROBE_H
#include "../support/probe_io.h"

#define OP(name) void probe_##name(const struct probe_req *r);
#include "probe_ops.def"
#undef OP
#endif
