/* Defer userspace self packets instead of reentering lwIP during output. */
#include "base/feature.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "engine/engine_internal.h"
#include "netstack/netstack.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <stdint.h>
#include <string.h>

enum {
    ENGINE_LOOPBACK_PACKETS = 8
};
static struct engine_loopback_packet {
    uint16_t length;
    uint8_t data[TAILCFG_MTU];
} engine_loopback_packets[ENGINE_LOOPBACK_PACKETS];
static struct loop_timer engine_loopback_timer;
static unsigned engine_loopback_head, engine_loopback_tail;

static void deliver(struct loop_timer *timer)
{
    for (unsigned i = 0;
         i < ENGINE_LOOPBACK_PACKETS && engine_loopback_head != engine_loopback_tail; i++) {
        const struct engine_loopback_packet *p =
            &engine_loopback_packets[engine_loopback_head % ENGINE_LOOPBACK_PACKETS];
        struct packet q;
        if (!packet_parse(&q, p->data, p->length))
            engine_netstack_input(&q);
        engine_loopback_head++;
    }
    if (engine_loopback_head != engine_loopback_tail)
        loop_timer_set(timer, 0);
}
int engine_loopback_output(const struct packet *q, size_t n)
{
    int drive = UTS_HAS_DRIVE && q->dst.port == TAILCFG_DRIVE_PORT && tailcfg_service_ip(&q->dst);
    if (!conn_userspace() ||
        (!drive && !netstack_local_ip(&q->dst) &&
         !(netstack_vip_flags(&q->dst) & NETSTACK_VIP_ACTIVE)))
        return 0;
    if (n <= TAILCFG_MTU && engine_loopback_tail - engine_loopback_head < ENGINE_LOOPBACK_PACKETS) {
        struct engine_loopback_packet *p =
            &engine_loopback_packets[engine_loopback_tail++ % ENGINE_LOOPBACK_PACKETS];
        memcpy(p->data, engine_ip_buffer(), n);
        p->length = (uint16_t)n;
        engine_loopback_timer.cb = deliver;
        loop_timer_set(&engine_loopback_timer, 0);
    }
    return 1;
}
void engine_loopback_clear(void)
{
    loop_timer_stop(&engine_loopback_timer);
    engine_loopback_head = engine_loopback_tail = 0;
}
