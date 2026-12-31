/* Supply lwIP's loop clock and RFC 6528 keyed initial sequence numbers. */
#include "base/bytes.h"
#include "base/loop.h"
#include "base/random.h"
#include "lwip/arch.h"
#include "lwip/ip_addr.h"
#include "lwip/sys.h"
#include "netstack/lwip_hooks.h"
#include <sodium/crypto_shorthash.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static uint8_t netstack_isn_key[crypto_shorthash_KEYBYTES];
static int netstack_isn_ready;

u32_t sys_now(void)
{
    return (u32_t)loop_now();
}

uint32_t netstack_lwip_isn(const ip_addr_t *local, uint16_t local_port, const ip_addr_t *remote,
                           uint16_t remote_port)
{
    if (!netstack_isn_ready) {
        random_bytes(netstack_isn_key, sizeof netstack_isn_key);
        netstack_isn_ready = 1;
    }
    uint8_t tuple[37] = {0}, hash[crypto_shorthash_BYTES];
    tuple[0] = IP_GET_TYPE(local);
    if (IP_GET_TYPE(local) == IPADDR_TYPE_V6) {
        memcpy(tuple + 1, ip_2_ip6(local)->addr, 16);
        memcpy(tuple + 17, ip_2_ip6(remote)->addr, 16);
    } else {
        memcpy(tuple + 1, &ip_2_ip4(local)->addr, 4);
        memcpy(tuple + 17, &ip_2_ip4(remote)->addr, 4);
    }
    put_be16(tuple + 33, local_port);
    put_be16(tuple + 35, remote_port);
    if (crypto_shorthash(hash, tuple, sizeof tuple, netstack_isn_key) != 0)
        abort();
    return be32(hash) + (uint32_t)(loop_now_us() / 4);
}
