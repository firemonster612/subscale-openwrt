/* Record magicsock's disco sends in binaries linked without magic_disco_tx.c. */
#ifndef SUBSCALE_TEST_DISCO_SEND_FIXTURE_H
#define SUBSCALE_TEST_DISCO_SEND_FIXTURE_H
#include "../support/check.h"
#include "magic/magic_disco_internal.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>

/* Every message the client sends, in order. */
struct disco_send_entry {
    struct magic_addr to;
    struct disco_shared shared;
    struct node_public derp_node;
    uint8_t via_derp;
    struct disco_msg m;
};
static struct disco_send_entry disco_send_log[64];
static size_t disco_send_count;
static size_t disco_send_max_ping_size = SIZE_MAX;
int magic_disco_send(const struct disco_shared *shared, const struct magic_addr *to,
                     const struct node_public *derp_node, const struct disco_msg *m)
{
    if (m->type == DISCO_PING && DISCO_PING_SIZE + m->padding > disco_send_max_ping_size) {
        errno = EMSGSIZE;
        return -1;
    }
    CHECK(disco_send_count < sizeof disco_send_log / sizeof *disco_send_log);
    struct disco_send_entry *s = &disco_send_log[disco_send_count++];
    s->to = *to;
    s->shared = *shared;
    s->via_derp = derp_node != NULL;
    if (derp_node)
        s->derp_node = *derp_node;
    s->m = *m;
    return 0;
}

#endif
