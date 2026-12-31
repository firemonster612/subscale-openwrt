/* HTTP/2 stream lookup: a freed slot is all zeroes, so stream ID 0 must never match one. */
#include "../support/check.h"
#include "base/fmt.h"
#include "proto/h2.h"
#include "proto/h2_internal.h"

int main(void)
{
    static struct h2_conn c;
    CHECK(!h2_find_stream(&c, 0));
    c.streams[1].id = 5;
    CHECK(h2_find_stream(&c, 5) == &c.streams[1]);
    CHECK(!h2_find_stream(&c, 7) && !h2_find_stream(&c, 0));
    return 0;
}
