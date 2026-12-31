/* SSDP discovery replies from any host on the LAN: portmap_ssdp_parse on any datagram of at
 * most 24 bytes, and its header callback on any name and any value of at most 400 bytes,
 * longer than every field it keeps. The HTTP/1 parser under it is proved from every state in
 * tools/cbmc/http1.c; the callback is static, so the proof includes its file.
 * cbmc-sources: src/proto/http1.c src/base/parse.c src/base/hex.c
 * cbmc-flags: --unwind 26 --unwindset strlen.0:402
 */
#include "../cbmc.h"
#include "portmap/portmap_ssdp.c"
#include <string.h>

enum {
    MAX = 24,
    VALUE_MAX = 400
};

static int fits(const struct portmap_meta *m)
{
    return strlen(m->location) < sizeof m->location && strlen(m->usn) < sizeof m->usn &&
        strlen(m->server) < sizeof m->server;
}

void harness(void)
{
    size_t n;
    const uint8_t *b = cbmc_input(MAX, &n);
    struct portmap_meta m;
    if (!portmap_ssdp_parse(b, n, &m))
        __CPROVER_assert(fits(&m), "headers fit");

    static const char *const names[] = {"location", "usn", "server", "st"};
    m = (struct portmap_meta){0};
    for (int i = 0; i < 2; i++) {
        unsigned which = nondet_unsigned();
        __CPROVER_assume(which < sizeof names / sizeof names[0]);
        const char *value = cbmc_string(VALUE_MAX, &n);
        if (meta_header(&m, names[which], value))
            break;
    }
    __CPROVER_assert(fits(&m), "headers fit");
}
