/* The engine's packet filter hook, rebuilt from every netmap. */
#ifndef SUBSCALE_ENGINE_FILTER_H
#define SUBSCALE_ENGINE_FILTER_H
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "proto/packet.h"

struct engine_lan;
/* engine_filter.c: the packet filter, rebuilt from every netmap. */
enum {
    ENGINE_FILTER_IN,
    ENGINE_FILTER_OUT
};
int engine_filter_packet(int direction, const struct packet *q);
int engine_filter_self_disco(const struct packet *q);
void engine_filter_track_out(const struct packet *q);
/* Tunnel traffic to the Taildrive accessor on Quad100, which only the host may reach. */
int engine_filter_drive_service(const struct packet *q);
int engine_filter_peerapi(const struct packet *q);
void engine_filter_build(const struct netmap *nm, const struct nm_node *self,
                         const struct ipn_prefs *prefs, const struct engine_lan *lan);
void engine_filter_shields_up(int enabled);
void engine_filter_clear(void);
void engine_filter_reset(void);
#endif
