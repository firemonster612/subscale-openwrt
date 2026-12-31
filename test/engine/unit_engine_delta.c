/* Mixed map deltas give the same WireGuard routes, DNS configuration and endpoint history
 * whether the engine takes the ones the netmap calls narrow through engine_netmap_changed, as
 * ipn does, or reconfigures fully after each. Each way runs in its own process. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/scratch.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "crypto/crypto.h"
#include "dns/dns_os.h"
#include "engine/engine.h"
#include "engine/engine_internal.h"
#include "engine_fixture.h"
#include "magic/magic_debug.h"
#include "proto/json_write.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

enum {
    PEERS = 12,
    NEW_PEER = 40
};
static struct netmap nm;
static uint8_t arena[256 * 1024];
static const struct node_private self_priv = {{1}};
static const struct ipn_prefs prefs = {.route_all = 1, .corp_dns = 1};
static int out = -1;

/* prefix and the public key of the private key seed * 8. */
static void key_text(char text[74], const char *prefix, unsigned seed)
{
    uint8_t priv[32] = {0}, pub[32];
    put_le32(priv, seed * 8);
    crypto_x25519_base(pub, priv);
    fmt_key(text, prefix, pub);
}
/* A peer as control sends it whole; key and port vary what changes between sends. */
struct peer {
    unsigned id, key, home, port;
    int online;
};
static size_t peer_json(char *json, size_t cap, struct peer p)
{
    char key[74], disco[74];
    key_text(key, "nodekey:", p.key);
    key_text(disco, "discokey:", p.key + 1000);
    return fmt(json, cap,
               "{\"ID\":%u,\"Key\":\"%s\",\"DiscoKey\":\"%s\","
               "\"Name\":\"peer%u.example.ts.net.\",\"Online\":%s,\"HomeDERP\":%u,"
               "\"Addresses\":[\"100.64.0.%u/32\",\"fd7a:115c:a1e0::%u/128\"],"
               "\"AllowedIPs\":[\"100.64.0.%u/32\",\"fd7a:115c:a1e0::%u/128\",\"10.%u.0.0/16\"],"
               "\"Endpoints\":[\"192.0.2.%u:%u\",\"198.51.100.%u:41641\"]}",
               p.id, key, disco, p.id, p.online ? "true" : "false", p.home, p.id, p.id, p.id, p.id,
               p.id, p.id, p.port, p.id);
}
static struct peer peer(unsigned id)
{
    return (struct peer){id, id, 1, 41641, 1};
}
static void apply(const char *json)
{
    netmap_apply(&nm, json, strlen(json));
}
static void start(void)
{
    static char json[16384];
    char self[73];
    engine_fixture_init(NULL);
    netmap_init(&nm, arena, sizeof arena);
    struct node_public pub;
    engine_fixture_node_key(&self_priv, &pub, self);
    size_t n = fmt(json, sizeof json,
                   "{\"Node\":{\"ID\":1,\"Key\":\"%s\",\"Name\":\"self.example.ts.net.\","
                   "\"Addresses\":[\"100.64.0.1/32\"],\"MachineAuthorized\":true},"
                   "\"DNSConfig\":{\"Resolvers\":[{\"Addr\":\"192.0.2.53\"}],"
                   "\"Domains\":[\"example.ts.net\"],\"Proxied\":true},\"Peers\":[",
                   self);
    for (unsigned id = 2; id < 2 + PEERS; id++) {
        n += peer_json(json + n, sizeof json - n, peer(id));
        json[n++] = id + 1 < 2 + PEERS ? ',' : ']';
    }
    fmt(json + n, sizeof json - n, "}");
    apply(json);
    (void)netmap_take_changes(&nm);
    engine_reconfig(&nm, &self_priv, &prefs);
}

static void put(const void *p, size_t n)
{
    CHECK(write(out, p, n) == (ssize_t)n);
}
/* History JSON without its timestamps. */
static void put_history(const struct node_public *key)
{
    static char buf[16384], kept[16384];
    struct json_w w;
    json_w_init(&w, buf, sizeof buf);
    const char *err = magic_debug_peer_changes(&w, key);
    const char *text = err ? err : buf;
    size_t len = err ? strlen(err) : w.len, k = 0;
    for (size_t i = 0; i < len; i++) {
        if (!strncmp(text + i, "\"When\":\"", 8)) {
            i = (size_t)(strchr(text + i + 8, '"') - text) + 1;
            continue;
        }
        kept[k++] = text[i];
    }
    put(kept, k);
}
static void snapshot(void)
{
    for (unsigned id = 2; id <= NEW_PEER; id++) {
        struct netaddr a = {.family = AF_INET, .ip = {100, 64, 0, (uint8_t)id}};
        struct netaddr subnet = {.family = AF_INET, .ip = {10, (uint8_t)id, 1, 1}};
        const struct node_public *k[] = {engine_route_peer(&a), engine_route_peer(&subnet)};
        for (unsigned i = 0; i < 2; i++)
            put(k[i] ? k[i] : &(const struct node_public){{0}}, 32);
        if (k[0])
            put_history(k[0]);
    }
    const struct dns_config *c = dns_os_config();
    put(&c->used, sizeof c->used);
    if (c->mem)
        put(c->mem, c->used);
}

/* Applies each delta and records the state after it; narrow takes the netmap's narrow
 * classification, as ipn does. Returns how many deltas went the narrow way. */
static unsigned run(int narrow)
{
    static char json[1024];
    char key[74];
    const char *steps[] = {
        "{\"OnlineChange\":{\"2\":false}}",
        "{\"PeersChangedPatch\":[{\"NodeID\":3,\"Endpoints\":[\"203.0.113.3:41641\"]}]}",
        "{\"PeersChangedPatch\":[{\"NodeID\":4,\"DERPRegion\":2}]}",
        "{\"PeerSeenChange\":{\"5\":true}}",
        NULL, /* PeersChanged: peer 6 with only Online different */
        NULL, /* PeersChanged: peer 7 with new endpoints and home */
        "{\"PeersRemoved\":[8]}",
        NULL, /* PeersChanged: a new peer */
        "{\"PeersChangedPatch\":[{\"NodeID\":3,\"Endpoints\":[\"203.0.113.3:41641\","
        "\"203.0.113.4:41641\"],\"DERPRegion\":3},{\"NodeID\":9,\"LastSeen\":"
        "\"2026-01-02T03:04:05Z\",\"Online\":false}]}",
        NULL, /* PeersChangedPatch: peer 2's key */
        "{\"PeersChangedPatch\":[{\"NodeID\":40,\"Endpoints\":[]}]}",
    };
    struct peer quiet = peer(6), moved = peer(7);
    quiet.online = 0;
    moved.home = 5;
    moved.port = 1234;
    const struct peer changed[] = {[4] = quiet, [5] = moved, [7] = peer(NEW_PEER)};
    unsigned narrowed = 0;
    for (size_t i = 0; i < sizeof steps / sizeof *steps; i++) {
        const char *step = steps[i];
        if (!step && i == 9) {
            key_text(key, "nodekey:", 77);
            fmt(json, sizeof json, "{\"PeersChangedPatch\":[{\"NodeID\":2,\"Key\":\"%s\"}]}", key);
            step = json;
        } else if (!step) {
            size_t n = fmt(json, sizeof json, "{\"PeersChanged\":[");
            n += peer_json(json + n, sizeof json - n, changed[i]);
            fmt(json + n, sizeof json - n, "]}");
            step = json;
        }
        apply(step);
        struct netmap_changes c = netmap_take_changes(&nm);
        if (narrow && netmap_changes_narrow(&c)) {
            engine_netmap_changed(&nm, &c);
            narrowed++;
        } else
            engine_reconfig(&nm, &self_priv, &prefs);
        put(&i, sizeof i);
        snapshot();
    }
    return narrowed;
}

int main(void)
{
    char paths[2][256];
    for (int narrow = 0; narrow < 2; narrow++) {
        close(scratch_file(paths[narrow], sizeof paths[0], "unit_engine_delta"));
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            out = open(paths[narrow], O_WRONLY | O_CREAT | O_TRUNC, 0600);
            CHECK(out >= 0);
            start();
            unsigned narrowed = run(narrow);
            /* All but the removal, the new peer and the new key. */
            CHECK(narrowed == (narrow ? 8u : 0u));
            _exit(0);
        }
        int st;
        CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && !WEXITSTATUS(st));
    }
    static char got[2][(1 << 20) + 1];
    size_t a = read_file(paths[0], got[0], sizeof got[0]);
    size_t b = read_file(paths[1], got[1], sizeof got[1]);
    CHECK(a && a == b && !memcmp(got[0], got[1], a));
    unlink(paths[0]);
    unlink(paths[1]);
    return 0;
}
