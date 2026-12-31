/* The RAM ring: order, wrapping, dropping the oldest, and entries larger than the ring. */
#include "../support/check.h"
#include "logtail/logtail_internal.h"
#include <string.h>

static struct logtail_ring ring;
static uint8_t entry[LOGTAIL_RING_SIZE + 1], out[LOGTAIL_RING_SIZE];

static void fill(uint8_t tag, size_t n)
{
    memset(entry, tag, n);
    entry[0] = tag;
    entry[n - 1] = (uint8_t)~tag;
}
static size_t pop_expect(uint8_t tag, size_t n)
{
    CHECK(logtail_ring_peek(&ring) == n);
    CHECK(logtail_ring_pop(&ring, out) == n);
    for (size_t i = 1; i + 1 < n; i++)
        CHECK(out[i] == tag);
    CHECK(out[0] == tag && out[n - 1] == (uint8_t)~tag);
    return n;
}
int main(void)
{
    CHECK(!logtail_ring_peek(&ring));
    fill('a', 10);
    CHECK(!logtail_ring_push(&ring, entry, 10));
    fill('b', 3);
    CHECK(!logtail_ring_push(&ring, entry, 3));
    pop_expect('a', 10);
    pop_expect('b', 3);
    CHECK(!ring.used && !ring.dropped);

    /* Entries that cross the end of the storage come back whole, prefix included. */
    ring.head = LOGTAIL_RING_SIZE - 1;
    fill('c', 100);
    CHECK(!logtail_ring_push(&ring, entry, 100));
    fill('d', 50);
    CHECK(!logtail_ring_push(&ring, entry, 50));
    pop_expect('c', 100);
    pop_expect('d', 50);

    /* A full ring makes room by dropping its oldest entries. */
    const size_t sixth = LOGTAIL_RING_SIZE / 6 - LOGTAIL_ENTRY_PREFIX;
    for (uint8_t t = 0; t < 8; t++) {
        fill(t, sixth);
        CHECK(!logtail_ring_push(&ring, entry, sixth));
    }
    CHECK(ring.dropped == 2);
    for (uint8_t t = 2; t < 8; t++)
        pop_expect(t, sixth);
    CHECK(!ring.used);

    /* An entry larger than the whole ring is dropped and leaves the ring as it was. */
    fill('e', 20);
    CHECK(!logtail_ring_push(&ring, entry, 20));
    CHECK(logtail_ring_push(&ring, entry, LOGTAIL_RING_SIZE - 1) == -1);
    CHECK(ring.dropped == 3);
    pop_expect('e', 20);

    /* The largest entry that fits takes the whole ring and evicts everything else. */
    fill('f', 5);
    CHECK(!logtail_ring_push(&ring, entry, 5));
    fill('g', LOGTAIL_RING_SIZE - LOGTAIL_ENTRY_PREFIX);
    CHECK(!logtail_ring_push(&ring, entry, LOGTAIL_RING_SIZE - LOGTAIL_ENTRY_PREFIX));
    CHECK(ring.dropped == 4 && ring.used == LOGTAIL_RING_SIZE);
    pop_expect('g', LOGTAIL_RING_SIZE - LOGTAIL_ENTRY_PREFIX);
    CHECK(logtail_ring_push(&ring, entry, 0) == -1);
    fill('h', 4);
    CHECK(!logtail_ring_push(&ring, entry, 4));
    CHECK(logtail_ring_pop(&ring, NULL) == 4 && !ring.used);
    /* An empty ring pops nothing and stays empty. */
    size_t head = ring.head;
    CHECK(logtail_ring_pop(&ring, out) == 0 && !ring.used && ring.head == head);
    return 0;
}
