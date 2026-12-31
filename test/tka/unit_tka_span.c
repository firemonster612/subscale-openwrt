/* A span lookup at the end of its buffer, or over a string that runs past it, views nil and
 * consumes nothing; a whole value is viewed and consumed. */
#include "../support/check.h"
#include "tka/tka.h"
#include "tka/tka_cbor_internal.h"
#include "tka/tka_internal.h"

int main(void)
{
    static const uint8_t buf[] = {0x43, 'a', 'b', 'c', 0x01, 0x45, 'x'};
    struct cbor_r r = {buf, 4, 0};
    struct tka_span s = tka_span_at(&r);
    CHECK(!s.nil && s.off == 1 && s.len == 3 && r.pos == 4);
    s = tka_span_at(&r); /* truncated: no head left */
    CHECK(s.nil && r.pos == 4);
    r = (struct cbor_r){buf, sizeof buf, 4};
    s = tka_span_at(&r);
    CHECK(!s.nil && s.off == 4 && s.len == 1 && r.pos == 5);
    s = tka_span_at(&r); /* five bytes promised, one present */
    CHECK(s.nil && r.pos == 5);
    return 0;
}
