/* One response parses at a time across netmaps: a second map's feed is refused while
 * another map's response is mid-parse, and every way a parse is abandoned frees the next. */
#include "base/fmt.h"
#include "netmap_pending_fixture.h"

static void interleave_is_refused(void)
{
    netmap_pending_start();
    CHECK(netmap_pending_feed(&netmap_pending_a, "{\"Domain\":\"a") == 0);
    CHECK(netmap_pending_feed(&netmap_pending_b, "{\"Domain\":\"b1\"}") == NETMAP_BUSY);
    CHECK(netmap_end(&netmap_pending_b) == NETMAP_BUSY);
    netmap_abort(&netmap_pending_b); /* not b's parse: a's goes on */
    CHECK(netmap_pending_feed(&netmap_pending_a, "1\"}") == 0 &&
          netmap_end(&netmap_pending_a) == 1);
    CHECK(!strcmp(netmap_pending_domain(&netmap_pending_a), "a1") &&
          !strcmp(netmap_pending_domain(&netmap_pending_b), "b0"));
    CHECK(netmap_pending_apply(&netmap_pending_b, "{\"Domain\":\"b1\"}") == 1 &&
          !strcmp(netmap_pending_domain(&netmap_pending_b), "b1"));
}

/* control_map_disconnected aborts a frame the stream dropped mid-parse. */
static void abort_frees_the_parse(void)
{
    netmap_pending_start();
    CHECK(netmap_pending_feed(&netmap_pending_a, "{\"Domain\":\"lost") == 0);
    netmap_abort(&netmap_pending_a);
    CHECK(netmap_pending_apply(&netmap_pending_b, "{\"Domain\":\"b1\"}") == 1);
    CHECK_STR(netmap_pending_domain(&netmap_pending_a), "a0");
    CHECK(netmap_pending_apply(&netmap_pending_a, "{\"Domain\":\"a1\"}") == 1 &&
          !strcmp(netmap_pending_domain(&netmap_pending_a), "a1"));
}

/* A failed feed leaves the parse open until its end or abort, as callers that stop
 * feeding after an error (the CLI's netcheck, the cache's replay) rely on init to drop it. */
static void init_frees_the_parse(void)
{
    netmap_pending_start();
    CHECK(netmap_pending_feed(&netmap_pending_a, "{\"Domain\":") == 0);
    CHECK(netmap_pending_feed(&netmap_pending_a, "]") == NETMAP_INVALID);
    CHECK(netmap_pending_feed(&netmap_pending_b, "{}") == NETMAP_BUSY);
    netmap_init(&netmap_pending_a, netmap_pending_arenas[0], sizeof netmap_pending_arenas[0]);
    CHECK(netmap_pending_apply(&netmap_pending_b, "{\"Domain\":\"b1\"}") == 1);
}

int main(void)
{
    interleave_is_refused();
    abort_frees_the_parse();
    init_frees_the_parse();
    return 0;
}
