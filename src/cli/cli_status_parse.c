/* Fetch LocalAPI's ipnstate.Status and decode the fields the commands read. */
#include "base/netaddr.h"
#include "base/static_check.h"
#include "cli/cli_file_status.h"
#include "cli/cli_http.h"
#include "cli/cli_status.h"
#include "ipn/ipn_state.h"
#include "netmap/exit_node.h"
#include "netmap/netmap.h"
#include "proto/json.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The object that holds a field's key. A node is Self or one of Peer's values. */
enum status_scope {
    IN_STATUS,
    IN_NODE,
    IN_LOCATION, /* a node's Location */
    IN_USER      /* one of User's values */
};
/* The JSON type a field takes and how it is stored; a value of another type leaves the
 * field alone. TEXT truncates to the field's size; INT stores 0 for a number that is not
 * an int64; FLAG is set by true only; ADDRS
 * appends the strings that parse as IP addresses until it holds max. */
enum status_kind {
    TEXT,
    INT,
    FLAG,
    ADDRS
};
struct status_field {
    const char *key;
    uint8_t scope, kind;
    uint8_t max;     /* ADDRS: entries; 0 for a single value */
    uint16_t size;   /* TEXT: one string's capacity; ADDRS: one address's */
    uint32_t offset; /* in the scope's struct */
    uint32_t count;  /* ADDRS: offset of its uint8_t entry count */
};
/* Each row's member must have the type its kind stores, or the build fails. */
#define WRONG_TYPE "a status field's member has the wrong type"
#define IS_TEXT(m) STATIC_CHECK(_Generic((m), char *: 1, default: 0), WRONG_TYPE)
#define IS_INT(m) STATIC_CHECK(_Generic((m), int64_t: 1, default: 0), WRONG_TYPE)
#define IS_BYTE(m) STATIC_CHECK(_Generic((m), uint8_t: 1, default: 0), WRONG_TYPE)
#define IS_ADDR(m) STATIC_CHECK(_Generic((m), struct netaddr: 1, default: 0), WRONG_TYPE)
#define TEXT_FIELD(scope, type, member, key) \
    {key, \
     scope, \
     TEXT, \
     0, \
     sizeof((type *)0)->member, \
     (uint32_t)(offsetof(type, member) + IS_TEXT(((type *)0)->member)), \
     0}
#define INT_FIELD(scope, type, member, key) \
    {key, scope, INT, 0, 0, (uint32_t)(offsetof(type, member) + IS_INT(((type *)0)->member)), 0}
#define FLAG_FIELD(scope, type, member, key) \
    {key, scope, FLAG, 0, 0, (uint32_t)(offsetof(type, member) + IS_BYTE(((type *)0)->member)), 0}
#define ADDRS_FIELD(scope, type, member, counter, key) \
    {key, \
     scope, \
     ADDRS, \
     sizeof((type *)0)->member / sizeof *((type *)0)->member, \
     sizeof *((type *)0)->member, \
     (uint32_t)(offsetof(type, member) + IS_ADDR(*((type *)0)->member)), \
     (uint32_t)(offsetof(type, counter) + IS_BYTE(((type *)0)->counter))}
static const struct status_field fields[] = {
    TEXT_FIELD(IN_STATUS, struct cli_status, backend_state, "BackendState"),
    TEXT_FIELD(IN_STATUS, struct cli_status, auth_url, "AuthURL"),
    TEXT_FIELD(IN_STATUS, struct cli_status, magic_dns_suffix, "MagicDNSSuffix"),
    TEXT_FIELD(IN_STATUS, struct cli_status, version, "Version"),
    FLAG_FIELD(IN_STATUS, struct cli_status, have_node_key, "HaveNodeKey"),
    ADDRS_FIELD(IN_STATUS, struct cli_status, ips, nips, "TailscaleIPs"),
    TEXT_FIELD(IN_NODE, struct cli_peer, id, "ID"),
    TEXT_FIELD(IN_NODE, struct cli_peer, key, "PublicKey"),
    TEXT_FIELD(IN_NODE, struct cli_peer, dns_name, "DNSName"),
    TEXT_FIELD(IN_NODE, struct cli_peer, host_name, "HostName"),
    TEXT_FIELD(IN_NODE, struct cli_peer, os, "OS"),
    TEXT_FIELD(IN_NODE, struct cli_peer, relay, "Relay"),
    TEXT_FIELD(IN_NODE, struct cli_peer, cur_addr, "CurAddr"),
    TEXT_FIELD(IN_NODE, struct cli_peer, peer_relay, "PeerRelay"),
    TEXT_FIELD(IN_NODE, struct cli_peer, last_seen, "LastSeen"),
    TEXT_FIELD(IN_NODE, struct cli_peer, last_write, "LastWrite"),
    INT_FIELD(IN_NODE, struct cli_peer, user_id, "UserID"),
    INT_FIELD(IN_NODE, struct cli_peer, alt_sharer_user_id, "AltSharerUserID"),
    INT_FIELD(IN_NODE, struct cli_peer, rx_bytes, "RxBytes"),
    INT_FIELD(IN_NODE, struct cli_peer, tx_bytes, "TxBytes"),
#ifndef UTS_OMIT_TAILDROP
    INT_FIELD(IN_NODE, struct cli_peer, taildrop_target, "TaildropTarget"),
#endif
    FLAG_FIELD(IN_NODE, struct cli_peer, online, "Online"),
    FLAG_FIELD(IN_NODE, struct cli_peer, active, "Active"),
    FLAG_FIELD(IN_NODE, struct cli_peer, exit_node, "ExitNode"),
    FLAG_FIELD(IN_NODE, struct cli_peer, exit_node_option, "ExitNodeOption"),
    FLAG_FIELD(IN_NODE, struct cli_peer, sharee_node, "ShareeNode"),
    ADDRS_FIELD(IN_NODE, struct cli_peer, ips, nips, "TailscaleIPs"),
    TEXT_FIELD(IN_LOCATION, struct exit_location, country, "Country"),
    TEXT_FIELD(IN_LOCATION, struct exit_location, country_code, "CountryCode"),
    TEXT_FIELD(IN_LOCATION, struct exit_location, city, "City"),
    TEXT_FIELD(IN_LOCATION, struct exit_location, city_code, "CityCode"),
    INT_FIELD(IN_LOCATION, struct exit_location, priority, "Priority"),
    TEXT_FIELD(IN_USER, struct cli_user, login, "LoginName"),
};

/* Decoding state: path depth 1 is the Status object. */
struct status_parse {
    struct cli_status *st;
    struct cli_peer *peer; /* the node being read: Self, or the latest of Peer's values */
    int user;              /* index of the stored user, or -1 */
    struct json_path path;
};

static void copy(char *dst, size_t cap, const char *s, size_t n)
{
    if (n >= cap)
        n = cap - 1;
    memcpy(dst, s, n);
    dst[n] = 0;
}

static int64_t number(const char *s, size_t n)
{
    int64_t v = 0;
    return json_parse_i64(s, n, &v) ? 0 : v;
}

/* The row for key in scope: a list's row for an array entry, else a single value's. */
static const struct status_field *find(enum status_scope scope, const char *key, int list)
{
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; i++)
        if (fields[i].scope == scope && (fields[i].max != 0) == list && !strcmp(fields[i].key, key))
            return &fields[i];
    return NULL;
}

static void store(const struct status_field *f, char *base, enum json_tok t, const char *s,
                  size_t n)
{
    switch ((enum status_kind)f->kind) {
    case TEXT:
        if (t == JSON_STR)
            copy(base + f->offset, f->size, s, n);
        return;
    case INT:
        if (t == JSON_NUM) {
            int64_t v = number(s, n);
            memcpy(base + f->offset, &v, sizeof v);
        }
        return;
    case FLAG:
        if (t == JSON_TRUE)
            base[f->offset] = 1;
        return;
    case ADDRS: {
        uint8_t *count = (uint8_t *)base + f->count;
        char *entry = base + f->offset + (size_t)f->size * *count, text[NETADDR_TEXT_MAX];
        if (t != JSON_STR || *count >= f->max)
            return;
        if (n >= sizeof text)
            return;
        copy(text, sizeof text, s, n);
        if (netaddr_parse((void *)entry, text))
            return;
        ++*count;
        return;
    }
    }
}

/* An object starts: Self, a peer or a user. */
static void open_object(struct status_parse *sp)
{
    struct cli_status *st = sp->st;
    int d = sp->path.depth;
    char(*key)[JSON_PATH_KEY] = sp->path.key;
    if (d == 1)
        cli_file_status_presence(st, false);
    else if (d == 2 && !strcmp(key[1], "Self")) {
        cli_file_status_presence(st, true);
        sp->peer = &st->self;
    } else if (d == 3 && !strcmp(key[1], "Peer")) {
        sp->peer = st->npeers < CLI_MAX_PEERS ? &st->peers[st->npeers++] : NULL;
        if (sp->peer) {
            memset(sp->peer, 0, sizeof *sp->peer);
            copy(sp->peer->key, sizeof sp->peer->key, key[2], strlen(key[2]));
        }
    } else if (d == 3 && !strcmp(key[1], "User")) {
        sp->user = st->nusers < CLI_MAX_USERS ? (int)st->nusers++ : -1;
        if (sp->user >= 0)
            st->users[sp->user] = (struct cli_user){.id = number(key[2], strlen(key[2]))};
    }
}

/* The scope of the value at the path's end, its struct, and the key naming its row: the
 * value's own key, or for an array entry the array's key. */
struct status_slot {
    enum status_scope scope;
    char *base;
    const char *key;
    int list;
};
static int locate(const struct status_parse *sp, struct status_slot *at)
{
    int d = sp->path.depth;
    const char(*key)[JSON_PATH_KEY] = sp->path.key;
    const char *container = d ? key[d - 1] : "";
    int in_self = d >= 2 && !strcmp(key[1], "Self"), in_peer = d >= 2 && !strcmp(key[1], "Peer");
    if (sp->peer && d >= 3 && !strcmp(container, "Location"))
        *at = (struct status_slot){IN_LOCATION, (char *)&sp->peer->location, key[d], 0};
    else if (d == 1)
        *at = (struct status_slot){IN_STATUS, (char *)sp->st, key[d], 0};
    else if (d == 2 && find(IN_STATUS, container, 1))
        *at = (struct status_slot){IN_STATUS, (char *)sp->st, container, 1};
    else if (sp->peer && ((d == 2 && in_self) || (d == 3 && in_peer)))
        *at = (struct status_slot){IN_NODE, (char *)sp->peer, key[d], 0};
    else if (sp->peer && ((d == 3 && in_self) || (d == 4 && in_peer)))
        *at = (struct status_slot){IN_NODE, (char *)sp->peer, container, 1};
    else if (sp->user >= 0 && d == 3 && !strcmp(key[1], "User"))
        *at = (struct status_slot){IN_USER, (char *)&sp->st->users[sp->user], key[d], 0};
    else
        return 0;
    return 1;
}

/* A node's CapMap holds "suggest-exit-node", whatever its value. */
static int suggests_exit(const struct json_path *path)
{
    int d = path->depth;
    const char(*key)[JSON_PATH_KEY] = path->key;
    return (d >= 4 && !strcmp(key[d - 2], "CapMap") && !strcmp(key[d - 1], "suggest-exit-node")) ||
        (d >= 3 && !strcmp(key[d - 1], "CapMap") && !strcmp(key[d], "suggest-exit-node"));
}

static void store_health(struct cli_status *st, const char *s, size_t n)
{
    uint32_t at = st->health_offsets[st->nhealth];
    if (st->nhealth == CLI_MAX_HEALTH || n >= sizeof st->health - at)
        return;
    copy(st->health + at, sizeof st->health - at, s, n);
    st->health_offsets[++st->nhealth] = at + (uint32_t)n + 1;
}

static int status_cb(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct status_parse *sp = ctx;
    json_path_token(&sp->path, t, s, n);
    if (t == JSON_KEY || t == JSON_OBJ_END || t == JSON_ARR_END ||
        sp->path.depth >= JSON_PATH_DEPTH)
        return 0;
    if (t == JSON_OBJ) {
        open_object(sp);
        return 0;
    }
    if (sp->peer && suggests_exit(&sp->path))
        sp->peer->suggest_exit = 1;
    if (t == JSON_STR && !truncated && sp->path.depth == 2 && !strcmp(sp->path.key[1], "Health")) {
        store_health(sp->st, s, n);
        return 0;
    }
    struct status_slot at;
    if (t == JSON_ARR || !locate(sp, &at))
        return 0;
    const struct status_field *f = find(at.scope, at.key, at.list);
    if (f)
        store(f, at.base, t, s, n);
    return 0;
}

/* The one status value, overwritten by each cli_get_status. */
static struct cli_status status;

const struct cli_status *cli_get_status(enum cli_status_peers peers)
{
    struct status_parse sp = {.st = &status, .user = -1};
    char scratch[NETMAP_METADATA_MAX];
    struct json_parser jp;
    memset(&status, 0, offsetof(struct cli_status, health));
    json_init(&jp, scratch, sizeof scratch, status_cb, &sp);
    if (lc_get_json(cli_status_path(peers), &jp))
        return NULL;
    status.state = cli_state_parse(status.backend_state);
    return &status;
}

enum ipn_state cli_state_parse(const char *name)
{
    for (int state = IPN_NO_STATE; state <= IPN_RUNNING; state++)
        if (!strcmp(name, ipn_state_name(state)))
            return (enum ipn_state)state;
    return IPN_UNKNOWN;
}
