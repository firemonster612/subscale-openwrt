/* An oversized RecvPacket arriving over DERP: the sender's key, then a padded disco Ping
 * opened as it streams, as magicsock's DERP reader hands it on.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/key.h"
#include "magic/magic_derp_internal.h"
#include "magic/magic_disco_internal.h"
#include "magic/magic_internal.h"
#include "magic/magic_path.h"
#include "magic/magicsock.h"
#include "proto/disco.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

void magic_derp_stream_feed(struct magic_derp_stream *s, uint16_t region, const uint8_t *p,
                            size_t n, size_t offset, size_t total)
{
    const size_t key = sizeof s->src.b;
    if (offset < key) {
        size_t take = n < key - offset ? n : key - offset;
        memcpy(s->src.b + offset, p, take);
        p += take;
        n -= take;
        offset += take;
        if (offset < key)
            return;
        s->from = (struct magic_src){magic_derp_addr(region), &s->src, 0};
        magic_derp_route_learn(&s->src, region);
        disco_stream_init(&s->disco, total - key, magic_disco_shared, &s->from);
    }
    magic_derp_capture_feed(s, p, n, offset - key, total - key);
    disco_stream_feed(&s->disco, p, n);
    if (offset + n != total)
        return;
    static struct disco_msg m;
    struct disco_public sender = *disco_stream_sender(&s->disco);
    if (!disco_stream_end(&s->disco, &m))
        magic_streamed_disco(&s->from, &sender, &m);
}
void magic_derp_stream_drop(struct magic_derp_stream *s)
{
    magic_derp_capture_drop(s);
    disco_stream_destroy(&s->disco);
}
