/* The ipnstate.Status the commands read from LocalAPI. */
#ifndef SUBSCALE_CLI_STATUS_H
#define SUBSCALE_CLI_STATUS_H
#include "base/netaddr.h"
#include "health/health_ids.h"
#include "ipn/ipn_state.h"
#include "netmap/exit_node.h"
#include "netmap/netmap.h"
#include "netmap/netmap_peers.h"
#include <stddef.h>
#include <stdint.h>

/* One char array per Warnable: the struct's size is the sum of their texts and arguments. */
#define CLI_HEALTH_TEXT(id, text, cap, ...) char id[sizeof(text) + (cap)];
struct cli_health_text_sizes {
    HEALTH_ALL(CLI_HEALTH_TEXT)
};
/* The ipnstate.Status fields the commands read. */
enum {
    CLI_MAX_IPS = 4,
    CLI_MAX_PEERS = NETMAP_MAX_PEERS,
    CLI_MAX_USERS = 2 * CLI_MAX_PEERS + 1,
    CLI_MAX_HEALTH = HEALTH_COUNT + 1, /* accept-routes hint */
    CLI_HEALTH_CAP = NETMAP_METADATA_MAX + sizeof(struct cli_health_text_sizes) + 128,
    CLI_VERSION_MAX = 128 /* the daemon's Version, with its NUL */
};
#undef CLI_HEALTH_TEXT
struct cli_peer {
    char id[64], key[80], dns_name[256], host_name[128], os[32], relay[64], cur_addr[64],
        peer_relay[96], last_seen[48], last_write[40];
    struct netaddr ips[CLI_MAX_IPS];
    uint8_t nips, online, active, exit_node, exit_node_option, sharee_node;
    struct exit_location location;
    uint8_t suggest_exit;
    int64_t user_id, alt_sharer_user_id, rx_bytes, tx_bytes;
#ifndef UTS_OMIT_TAILDROP
    int64_t taildrop_target;
#endif
};
struct cli_user {
    int64_t id;
    char login[128];
};
struct cli_status {
    enum ipn_state state;
    char backend_state[32], auth_url[512], magic_dns_suffix[256], version[CLI_VERSION_MAX];
    struct netaddr ips[CLI_MAX_IPS];
    uint32_t health_offsets[CLI_MAX_HEALTH + 1];
    uint8_t nips, nhealth, have_node_key;
#ifndef UTS_OMIT_TAILDROP
    uint8_t have_self, have_status;
#endif
    struct cli_peer self;
    size_t npeers, nusers;
    char health[CLI_HEALTH_CAP];
    struct cli_peer peers[CLI_MAX_PEERS];
    struct cli_user users[CLI_MAX_USERS];
};
static inline const char *cli_status_health(const struct cli_status *st, unsigned index)
{
    return st->health + st->health_offsets[index];
}
/* LocalClient.Status, or StatusWithoutPeers. */
enum cli_status_peers {
    CLI_STATUS_WITHOUT_PEERS,
    CLI_STATUS_WITH_PEERS
};
static inline const char *cli_status_path(enum cli_status_peers peers)
{
    return peers == CLI_STATUS_WITH_PEERS ? "/localapi/v0/status"
                                          : "/localapi/v0/status?peers=false";
}
/* GET status and decode it into the process's one status value; NULL after cli_fail.
 * Nothing is released: each call overwrites that value, so a result is valid until the next
 * call. */
const struct cli_status *cli_get_status(enum cli_status_peers peers);
/* ipnstate.SortPeers, skipping sharee nodes. */
size_t cli_status_sorted_peers(const struct cli_status *st, uint16_t order[CLI_MAX_PEERS]);
/* Decode the name in LocalAPI status JSON; IPN_UNKNOWN for a name it does not know. */
enum ipn_state cli_state_parse(const char *name);
static inline int cli_backend_usable(enum ipn_state state)
{
    return state == IPN_RUNNING || state == IPN_STARTING;
}
/* lastSeenFmt: ", last seen 5m ago", or "" for an unset time. */
void cli_last_seen(char *out, size_t cap, const char *when);
#endif
