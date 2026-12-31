/* Endpoint history at the peer limit: every peer is found by its key, a peer that leaves is
 * forgotten before a newcomer needs its slot, and a returning peer starts over. */
#define _GNU_SOURCE
#include "history_fixture.h"

int main(void)
{
    history_start();
    for (unsigned id = 2; id < 2 + NETMAP_MAX_PEERS; id++)
        CHECK(history_events(id) == 1);

    /* At the limit, the newcomer takes the slot the leaver frees. */
    unsigned newcomer = 5000;
    netmap_feed_text(&history_nm, "{\"PeersRemoved\":[5],\"PeersChanged\":[");
    history_feed_peer(newcomer, 1);
    netmap_feed_text(&history_nm, "]}");
    history_publish();
    CHECK(history_events(5) == -1 && history_events(newcomer) == 1 && history_events(6) == 1);

    netmap_feed_text(&history_nm, "{\"PeersRemoved\":[7],\"PeersChanged\":[");
    history_feed_peer(5, 1);
    netmap_feed_text(&history_nm, "]}");
    history_publish();
    CHECK(history_events(5) == 1 && history_events(7) == -1 && history_events(newcomer) == 1);

    /* A path delta for one peer adds to its history alone. */
    history_patch();
    CHECK(history_events(9) == 2 && history_events(10) == 1);

    /* A pause keeps history. */
    static const char reset[] = "stopAndReset-resetLocked";
    magic_set_config(NULL, NULL);
    magic_set_config(&history_priv, &history_nm);
    CHECK(history_events(9) == 2 && history_events_of(9, reset) > 0);
    magic_close();
    return 0;
}
