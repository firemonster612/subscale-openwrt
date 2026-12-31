/* The most peers a netmap holds, for tables sized by it without the netmap's interface. */
#ifndef SUBSCALE_NETMAP_PEERS_H
#define SUBSCALE_NETMAP_PEERS_H
/* Set by `make MAX_PEERS=n`. A response with more fails with NETMAP_TOO_MANY_PEERS, so every
 * table indexed by peer derives its size from this and cannot fill up: WireGuard slots,
 * routes, DNS, debug history, the CLI's status. Slot indexes are uint16_t. Reserve that is
 * never written is untouched .bss and costs no RAM. */
#ifndef NETMAP_MAX_PEERS
#define NETMAP_MAX_PEERS 1024
#endif
_Static_assert(NETMAP_MAX_PEERS >= 1 && NETMAP_MAX_PEERS < 65535, "peer slots are uint16_t");
#endif
