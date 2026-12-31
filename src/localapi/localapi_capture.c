/* The pcap stream from Tailscale feature/capture, with one subscriber per LocalAPI slot.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/bytes.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "engine/engine.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "magic/magicsock.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

enum {
    CAPTURE_META_SIZE = 4,
    CAPTURE_RECORD_SIZE = 16,
    CAPTURE_ADDRESS_MAX = 16,
    CAPTURE_DISCO_PATH = 254,
    CAPTURE_DISCO_HEADER = 1 + 32 + 2 + 2 + CAPTURE_ADDRESS_MAX + 2,
};
static size_t capture_count;
LOCALAPI_STATE(capture_sent, uint8_t);

static size_t global_header(struct localapi_req *r, char *out, size_t cap)
{
    /* Little endian pcap 2.4, snaplen 65535, LINKTYPE_USER0. */
    static const uint8_t pcap[] = {
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 147, 0, 0, 0,
    };
    uint8_t *sent = capture_sent(r);
    if (*sent)
        return LOCALAPI_STREAM_WAIT;
    if (cap < sizeof pcap)
        return LOCALAPI_STREAM_FULL;
    *sent = 1;
    memcpy(out, pcap, sizeof pcap);
    return sizeof pcap;
}

struct capture_record {
    const uint8_t *data;
    size_t n, header_len;
    uint8_t header[CAPTURE_RECORD_SIZE + CAPTURE_META_SIZE + CAPTURE_DISCO_HEADER];
};

static void capture_offer(struct localapi_req *r, const void *record)
{
    const struct capture_record *p = record;
    (void)localapi_stream_offer_parts(r, p->header, p->header_len, p->data, p->n);
}

static void capture_emit(struct capture_record *p, unsigned path)
{
    struct timespec now = loop_wall_clock();
    uint32_t size = (uint32_t)(p->header_len - CAPTURE_RECORD_SIZE + p->n);
    put_le32(p->header, (uint32_t)now.tv_sec);
    put_le32(p->header + 4, (uint32_t)(now.tv_nsec / 1000));
    put_le32(p->header + 8, size);
    put_le32(p->header + 12, size);
    p->header[16] = (uint8_t)path;
    p->header[17] = 0;
    p->header[18] = 0; /* No original SNAT address. */
    localapi_stream_each(LOCALAPI_CAPTURE, capture_offer, p);
}

static void capture_packet(enum engine_capture_path path, const uint8_t *ip, size_t n,
                           const uint8_t *dnat)
{
    if (n > TAILCFG_MTU)
        return;
    size_t addr = dnat ? netaddr_ip_len(*ip >> 4 == 4 ? AF_INET : AF_INET6) : 0;
    struct capture_record record = {.data = ip, .n = n, .header_len = 20 + addr};
    record.header[19] = (uint8_t)addr;
    if (dnat)
        memcpy(record.header + 20, dnat, addr);
    capture_emit(&record, (unsigned)path);
}

static void put_le16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}

static void capture_disco(const struct magic_src *src, const uint8_t *plain, size_t n)
{
    const size_t key_len = sizeof src->derp_node->b;
    size_t addr_len = netaddr_ip_len(src->addr.family);
    struct capture_record record = {
        .data = plain, .n = n, .header_len = 20 + 1 + key_len + 6 + addr_len};
    uint8_t *meta = record.header + 20;
    meta[0] = src->derp_node != NULL;
    if (src->derp_node)
        memcpy(meta + 1, src->derp_node->b, key_len);
    uint8_t *addr = meta + 1 + key_len;
    put_le16(addr, src->addr.port);
    put_le16(addr + 2, (uint16_t)addr_len);
    memcpy(addr + 4, src->addr.ip, addr_len);
    put_le16(addr + 4 + addr_len, (uint16_t)n);
    capture_emit(&record, CAPTURE_DISCO_PATH);
}

static void detach(void *ctx)
{
    (void)ctx;
    if (!--capture_count) {
        magic_capture_set(NULL);
        engine_capture_set(NULL);
    }
}

void localapi_serve_capture(struct localapi_req *r)
{
    if (!capture_count++) {
        magic_capture_set(capture_disco);
        engine_capture_set(capture_packet);
    }
    localapi_defer(r, detach);
    localapi_subscribe(r, global_header, NULL, LOCALAPI_CAPTURE);
}
