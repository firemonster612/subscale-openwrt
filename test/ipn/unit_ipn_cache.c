/* Check cache updates on disk and startup from reference-shaped records. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "../support/scratch.h"
#include "../support/wrap.h"
#include "base/feature.h"
#include "base/flag_env.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/loop.h"
#include "control/control.h"
#include "ipn/ipn.h"
#include "ipn/ipn_cache_store.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_state.h"
#include "netmap/netmap.h"
#include "netmap/netmap_metadata.h"
#include "proto/json_value.h"
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SELF_FILE "73656c66"
#define FILTER_FILE "66696c746572"
#define MISC_FILE "6d736963"
#define PEER_A_FILE "706565722d61"
#define PEER_Z_FILE "706565722d7a"

static const struct control_cb *control_cb;
static void *control_ctx;

int __real_control_start(const struct control_opts *, const struct control_cb *, void *);
int __wrap_control_start(const struct control_opts *opts, const struct control_cb *cb, void *ctx)
{
    control_cb = cb;
    control_ctx = ctx;
    return __real_control_start(opts, cb, ctx);
}
WRAP_STUB(control_start);

static void check_cache_writer(void)
{
    const char profile[] = "writer";
    int dir = ipn_cache_open(profile, 1);
    CHECK(dir >= 0);
    struct netmap map;
    uint8_t arena[16384];
    netmap_init(&map, arena, sizeof arena);
    netmap_reset(&map);
    netmap_apply(&map,
                 LIT("{\"Node\":{\"ID\":1,\"User\":1},"
                     "\"Peers\":[{\"ID\":2,\"StableID\":\"z\"},{\"ID\":3,\"StableID\":\"a\"}]}"));
    CHECK(!ipn_cache_write(dir, &map, 0));

    const struct timespec past[2] = {{1, 0}, {1, 0}};
    CHECK(!utimensat(dir, PEER_A_FILE, past, 0));
    CHECK(!utimensat(dir, PEER_Z_FILE, past, 0));
    CHECK(!ipn_cache_write(dir, &map, 0));
    struct stat st;
    CHECK(!fstatat(dir, PEER_A_FILE, &st, 0) && st.st_mtim.tv_sec == 1);
    CHECK(!fstatat(dir, PEER_Z_FILE, &st, 0) && st.st_mtim.tv_sec == 1);

    netmap_apply(&map, LIT("{\"PeersChangedPatch\":[{\"NodeID\":3,\"DERPRegion\":7}]}"));
    CHECK(!ipn_cache_write_delta(dir, &map));
    CHECK(!fstatat(dir, PEER_Z_FILE, &st, 0) && st.st_mtim.tv_sec == 1);
    int fd = openat(dir, PEER_A_FILE, O_RDONLY | O_CLOEXEC);
    char json[512];
    ssize_t n = read(fd, json, sizeof json - 1);
    CHECK(n > 0 && !close(fd));
    json[n] = 0;
    CHECK(strstr(json, "\"HomeDERP\":7"));

    netmap_apply(&map, LIT("{\"PeersRemoved\":[3]}"));
    CHECK(!ipn_cache_write_delta(dir, &map));
    CHECK(faccessat(dir, PEER_A_FILE, F_OK, 0) && errno == ENOENT);
    netmap_reset(&map);
    netmap_apply(&map, LIT("{\"Node\":{\"ID\":1,\"User\":1},\"Peers\":[]}"));
    CHECK(!ipn_cache_write(dir, &map, 0));
    CHECK(faccessat(dir, PEER_Z_FILE, F_OK, 0) && errno == ENOENT);

    netmap_apply(&map, LIT("{\"PeersChanged\":[{\"ID\":3,\"StableID\":\"a\"}]}"));
    CHECK(!ipn_cache_write(dir, &map, 0));
    CHECK(!faccessat(dir, PEER_A_FILE, F_OK, 0));
    CHECK(!unlinkat(dir, FILTER_FILE, 0) && !symlinkat("unwritable", dir, FILTER_FILE));
    netmap_apply(&map, LIT("{\"PeersRemoved\":[3]}"));
    CHECK(ipn_cache_write(dir, &map, 0));
    CHECK(faccessat(dir, SELF_FILE, F_OK, 0) && errno == ENOENT);
    CHECK(faccessat(dir, PEER_A_FILE, F_OK, 0) && errno == ENOENT);
    close(dir);
    ipn_cache_delete(profile);
}

static int drop_unsigned(const struct netmap *m, uint8_t drop[NETMAP_FILTER_MAX / 8])
{
    const struct nm_node *p = netmap_first(m, netmap_state(m)->peers);
    size_t len;
    if (p && !netmap_metadata(m, p, NM_META_KEY_SIGNATURE, &len))
        drop[0] = 1;
    return 0;
}

static void check_cache_eviction(void)
{
    if (!UTS_HAS_TAILNETLOCK)
        return;
    const char profile[] = "locked";
    int dir = ipn_cache_open(profile, 1);
    CHECK(dir >= 0);
    struct netmap map;
    uint8_t arena[16384];
    netmap_init(&map, arena, sizeof arena);
    netmap_set_filter(&map, drop_unsigned);
    netmap_apply(&map,
                 LIT("{\"Node\":{\"ID\":1,\"User\":1},\"Peers\":["
                     "{\"ID\":2,\"StableID\":\"a\",\"KeySignature\":\"AQ==\"}]}"));
    CHECK(!ipn_cache_write(dir, &map, 0));
    CHECK(!faccessat(dir, PEER_A_FILE, F_OK, 0));
    netmap_apply(&map, LIT("{\"PeersChanged\":[{\"ID\":2,\"StableID\":\"a\",\"Name\":\"new\"}]}"));
    CHECK(!netmap_first(&map, netmap_state(&map)->peers));
    CHECK(!ipn_cache_write_delta(dir, &map));
    CHECK(faccessat(dir, PEER_A_FILE, F_OK, 0) && errno == ENOENT);
    close(dir);
    ipn_cache_delete(profile);
}

static void seed(int dir, const char *name, const char *json)
{
    int fd = openat(dir, name, O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0 && !write_all(fd, json, strlen(json)) && !close(fd));
}

static int note_domain(void *ctx, const uint8_t *data, size_t len)
{
    if (len == sizeof ",\"Domain\":" - 1 && !memcmp(data, LIT(",\"Domain\":")))
        *(int *)ctx = 1;
    return 0;
}

static void check_cache_read_limit(void)
{
    const char profile[] = "read-limit";
    int dir = ipn_cache_open(profile, 1);
    CHECK(dir >= 0);
    seed(dir, SELF_FILE, "{\"Node\":{}}");
    seed(dir, MISC_FILE, "{\"Domain\":\"example.test\"}");
    int seen = 0;
    CHECK(!ipn_cache_read(&dir, note_domain, &seen) && seen);

    /* Even a sparse oversized record must be rejected before reading its fields. */
    int fd = openat(dir, MISC_FILE, O_WRONLY | O_CLOEXEC);
    CHECK(fd >= 0 && !ftruncate(fd, NETMAP_JSON_BYTES_MAX) && !close(fd));
    seen = 0;
    CHECK(ipn_cache_read(&dir, note_domain, &seen) && !seen);
    close(dir);
    ipn_cache_delete(profile);
}

static void create_profile(const char *state, char profile_key[IPN_PROFILE_KEY_MAX])
{
    CHECK(loop_init() == 0 && ipn_store_open(state) == 0);
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_INPUT);
    p.logged_out = 0;
    p.want_running = 1;
    p.persist.present = 1;
    const uint8_t key[32] = {1};
    memcpy(p.persist.private_node_key.key.b, key, sizeof key);
    fmt_copy(p.persist.node_id, sizeof p.persist.node_id, "saved-id");
    struct nl_public nl_pub;
    CHECK(ipn_nl_key(&p, &nl_pub) == 1);
    char machine[73];
    fmt_key(machine, "privkey:", key);
    CHECK(ipn_store_put("_machinekey", machine, strlen(machine)) == 0);
    ipn_profile_create(profile_key, &p, NULL);
    CHECK(*profile_key);
}

static void check_cache_misc_writer(void)
{
    const char profile[] = "misc-writer";
    int dir = ipn_cache_open(profile, 1);
    CHECK(dir >= 0);
    struct netmap map;
    uint8_t arena[16384];
    netmap_fixture(
        &map, arena, sizeof arena,
        LIT("{\"Node\":{\"ID\":1,\"User\":1},\"DomainDataPlaneAuditLogID\":\"audit-id\","
            "\"DisplayMessages\":{\"old\":{\"Title\":\"old\"},\"keep\":{\"Title\":\"keep\"}}}"));
    netmap_apply(&map, LIT("{\"DisplayMessages\":{\"old\":null,\"new\":{\"Title\":\"new\"}}}"));
    CHECK(!ipn_cache_write(dir, &map, 0));
    char json[1024];
    int fd = openat(dir, MISC_FILE, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    ssize_t n = read(fd, json, sizeof json - 1);
    CHECK(n > 0 && !close(fd));
    json[n] = 0;
    CHECK(strstr(json, "\"DomainAuditLogID\":\"audit-id\""));
    CHECK(strstr(json, "\"keep\":{\"Title\":\"keep\"}"));
    CHECK(strstr(json, "\"new\":{\"Title\":\"new\"}"));
    CHECK(!strstr(json, "\"old\":"));
    close(dir);
    ipn_cache_delete(profile);
}

static void check_cache_misc_loaded(const struct netmap *m)
{
    const struct nm_state *s = netmap_state(m);
    size_t len;
    const char *notice = json_value_member(netmap_string(m, s->display_messages),
                                           s->display_messages.len, "notice", &len);
    CHECK(notice &&
          len ==
              sizeof "{\"Title\":\"Notice\",\"Text\":\"Stored notice\",\"Severity\":\"low\"}" - 1);
    CHECK(!memcmp(notice,
                  LIT("{\"Title\":\"Notice\",\"Text\":\"Stored notice\",\"Severity\":\"low\"}")));
    CHECK_STR(netmap_string(m, s->domain_audit_log_id), "audit-id");
}

static void check_cache_loader(const char *state)
{
    char profile_key[IPN_PROFILE_KEY_MAX] = "";
    create_profile(state, profile_key);
    int dir = ipn_cache_open(ipn_profile_id(profile_key), 1);
    CHECK(dir >= 0);
    seed(dir, SELF_FILE,
         "{\"Node\":{\"ID\":1,\"User\":1,\"HomeDERP\":1,\"MachineAuthorized\":true}}");
    CHECK(!ipn_init(state, 0, NULL) && !ipn_start(NULL, NULL));
    CHECK(netmap_is_cached(ipn_netmap()));
    CHECK(faccessat(dir, SELF_FILE, F_OK, 0) && errno == ENOENT);
    ipn_shutdown();

    seed(dir, PEER_A_FILE, "{\"Node\":{\"ID\":3,\"StableID\":\"a\"}}");
    seed(dir, PEER_Z_FILE, "{\"Node\":{\"ID\":2,\"StableID\":\"z\"}}");
    CHECK(!ipn_init(state, 0, NULL) && !ipn_start(NULL, NULL));
    CHECK(!ipn_netmap());
    ipn_shutdown();

    seed(dir, SELF_FILE,
         "{\"Node\":{\"ID\":1,\"User\":1,\"MachineAuthorized\":true,"
         "\"StableID\":\"cached-id\",\"KeyExpiry\":\"2020-01-01T00:00:00Z\","
         "\"CapMap\":{\"cache-network-maps\":[]}}}");
    seed(
        dir, MISC_FILE,
        "{\"MachineKey\":\"mkey:0000000000000000000000000000000000000000000000000000000000000000\","
        "\"CollectServices\":false,\"DisplayMessages\":{\"notice\":{\"Title\":\"Notice\","
        "\"Text\":\"Stored notice\",\"Severity\":\"low\"}},\"TKAEnabled\":false,"
        "\"TKAHead\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
        "\"Domain\":\"example.test\",\"DomainAuditLogID\":\"audit-id\"}");
    char before[8192], after[8192];
    size_t len = read_file(state, before, sizeof before);
    CHECK(len > 0);
    CHECK(!ipn_init(state, 0, NULL) && !ipn_start(NULL, NULL));
    const struct netmap *m = ipn_netmap();
    CHECK(ipn_state() == IPN_NEEDS_LOGIN && netmap_is_cached(m));
    check_cache_misc_loaded(m);
    const struct nm_node *first = netmap_first(m, netmap_state(m)->peers);
    CHECK(first && first->id == 2);
    const struct nm_node *second = netmap_next(m, first);
    CHECK(second && second->id == 3 && !netmap_next(m, second));
    CHECK(read_file(state, after, sizeof after) == len && !memcmp(before, after, len));
    ipn_shutdown();

    CHECK(!setenv("TS_USE_CACHED_NETMAP", "f", 1));
    CHECK(!ipn_init(state, 0, NULL) && !ipn_start(NULL, NULL));
    CHECK(!ipn_netmap() && !faccessat(dir, SELF_FILE, F_OK, 0));
    ipn_shutdown();
    CHECK(!unsetenv("TS_USE_CACHED_NETMAP"));

    if (UTS_HAS_DEBUG) {
        CHECK(!ipn_debug_action("clear-netmap-cache", 0));
        CHECK(faccessat(dir, SELF_FILE, F_OK, 0) && errno == ENOENT);
        seed(dir, SELF_FILE, "{}");
    }
    char path[512];
    fmt(path, sizeof path, "%s/profile-data/%s", ipn_var_root(), ipn_profile_id(profile_key));
    CHECK(!ipn_profile_delete(profile_key));
    CHECK(access(path, F_OK) && errno == ENOENT);
    CHECK(faccessat(dir, SELF_FILE, F_OK, 0) && errno == ENOENT);
    close(dir);
}

static void check_cache_policy(const char *state)
{
    char profile_key[IPN_PROFILE_KEY_MAX] = "";
    create_profile(state, profile_key);
    CHECK(!ipn_init(state, 0, NULL) && !ipn_start(NULL, NULL));
    struct netmap map;
    uint8_t arena[16384];
    netmap_init(&map, arena, sizeof arena);
    const struct control_status status = {.logged_in = 1, .nm = &map};
    netmap_apply(&map,
                 LIT("{\"Node\":{\"ID\":1,\"User\":1,\"StableID\":\"n1\","
                     "\"CapMap\":{\"cache-network-maps\":[],\"disable-delta-updates\":[]}},"
                     "\"PacketFilter\":[{\"SrcIPs\":[\"*\"],\"DstPorts\":[{"
                     "\"IP\":\"*\",\"Ports\":{\"First\":0,\"Last\":65535}}]}]}"));
    control_cb->status(control_ctx, &status);
    int dir = ipn_cache_open(ipn_current_profile_id(), 0);
    CHECK(dir >= 0);
    struct stat st;
    CHECK(!fstatat(dir, FILTER_FILE, &st, 0));
    CHECK(st.st_size > (off_t)strlen("{\"Rules\":[]}"));
    netmap_apply(&map, LIT("{\"PacketFilter\":[]}"));
    control_cb->status(control_ctx, &status);
    CHECK(!fstatat(dir, FILTER_FILE, &st, 0));
    CHECK(st.st_size == (off_t)strlen("{\"Rules\":[]}"));

    CHECK(!setenv(FLAG_NO_LOGS_ENV, "true", 1));
    netmap_apply(&map,
                 LIT("{\"Node\":{\"ID\":1,\"User\":1,\"StableID\":\"n1\","
                     "\"CapMap\":{\"https://tailscale.com/cap/data-plane-audit-logs\":[]}}}"));
    control_cb->status(control_ctx, &status);
    CHECK(!ipn_current_prefs()->want_running);
    CHECK(faccessat(dir, SELF_FILE, F_OK, 0) && errno == ENOENT);
    close(dir);
    CHECK(!unsetenv(FLAG_NO_LOGS_ENV));
    ipn_shutdown();
}

int main(void)
{
    char root[256], state[320];
    scratch_dir(root, sizeof root, "netmap-cache");
    fmt(state, sizeof state, "%s/state", root);
    ipn_set_var_root(root, state);
    check_cache_writer();
    check_cache_eviction();
    check_cache_read_limit();
    check_cache_misc_writer();
    check_cache_loader(state);
    CHECK(!unlink(state));
    check_cache_policy(state);
    scratch_remove(root);
    return 0;
}
