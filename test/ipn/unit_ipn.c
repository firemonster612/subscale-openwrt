/* ipn prefs and state file against bytes the reference tailscaled wrote. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/base64.h"
#include "base/fmt.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "proto/json_write.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void test_full_arena(void)
{
    char dir[256], path[256];
    scratch_unused_file(dir, path, sizeof path, "unit_ipn_full");
    static uint8_t value[IPN_STATE_MAX - 1]; /* one byte short of the arena: no room for "b" */
    static char encoded[(IPN_STATE_MAX + 1) / 3 * 4 + 1];
    base64_encode(encoded, value, sizeof value);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0);
    CHECK(write_all(fd, "{\"a\":\"", 6) == 0);
    CHECK(write_all(fd, encoded, strlen(encoded)) == 0);
    CHECK(write_all(fd, "\",\"b\":\"eA==\"}", 13) == 0);
    close(fd);
    CHECK(ipn_store_open(path) == -1);
    scratch_remove(dir);
}

/* A file store.New rejects leaves an empty memory store and its error in store.New's words,
 * as the reference logged them; the file stays as it was. */
static void test_invalid_store(void)
{
    char dir[256], path[256], got[128], want[512];
    scratch_unused_file(dir, path, sizeof path, "unit_ipn_invalid");
    static const struct {
        const char *contents, *error;
    } invalid[] = {
        {"garbage", "invalid character 'g' looking for beginning of value"},
        {"{\"key\":!}", "invalid character '!' looking for beginning of value"},
        {"{\"key\":\"eA==\"", "unexpected end of JSON input"},
        {"", "unexpected end of JSON input"},
        {"[]", "json: cannot unmarshal array into Go value of type map[string]interface {}"},
    };
    for (size_t i = 0; i < sizeof invalid / sizeof *invalid; i++) {
        size_t n = strlen(invalid[i].contents);
        write_file(path, invalid[i].contents);
        CHECK(ipn_store_open(path) == -1);
        fmt(want, sizeof want,
            "failed to migrate existing TPM-sealed state file to plaintext format: "
            "failed to unmarshal \"%s\": %s",
            path, invalid[i].error);
        CHECK_STR(ipn_store_error(), want);
        CHECK(ipn_store_put("key", "memory", 6) == 0);
        CHECK(read_file(path, got, sizeof got) == n && !memcmp(got, invalid[i].contents, n));
    }
    write_file(path, "{\"_machinekey\":1}");
    CHECK(ipn_store_open(path) == -1);
    CHECK_STR(ipn_store_error(),
              "json: cannot unmarshal number into Go struct field ._machinekey of type []uint8");
    unlink(path);
    CHECK(mkdir(path, 0700) == 0);
    CHECK(ipn_store_open(path) == -1); /* read(2) fails with EISDIR */
    fmt(want, sizeof want,
        "failed to migrate existing TPM-sealed state file to plaintext format: read %s: is a "
        "directory",
        path);
    CHECK_STR(ipn_store_error(), want);
    struct stat st;
    CHECK(stat(path, &st) == 0 && S_ISDIR(st.st_mode));
    CHECK(ipn_store_open("mem:") == 0 && !ipn_store_error());
    scratch_remove(dir);
}

/* paths.MkStateDir creates every missing parent of the state file. */
static void test_missing_parents(void)
{
    char dir[256], path[256];
    scratch_dir(dir, sizeof dir, "unit_ipn_parents");
    fmt(path, sizeof path, "%s/a/b/c/state", dir);
    CHECK(ipn_store_open(path) == 0 && !ipn_store_error());
    struct stat st;
    CHECK(stat(path, &st) == 0 && S_ISREG(st.st_mode));
    *strrchr(path, '/') = 0;
    CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0700);
    scratch_remove(dir);
}

static void test_stale_temp(void)
{
    char dir[256], path[256], temp[264];
    scratch_unused_file(dir, path, sizeof path, "unit_ipn_mode");
    fmt(temp, sizeof temp, "%s.tmp", path);
    int fd = open(temp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0 && fchmod(fd, 0644) == 0);
    close(fd);
    CHECK(ipn_store_open(path) == 0);
    struct stat st;
    CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600);
    /* A stale symlink must be removed without touching its target. */
    CHECK(symlink(path, temp) == 0);
    CHECK(ipn_store_put("key", "secret", 6) == 0);
    CHECK(ipn_store_open(path) == 0);
    CHECK_STR(ipn_store_get("key", NULL), "secret");
    scratch_remove(dir);
}

/* The state file is created at 0600 less the umask. */
static void test_umask(void)
{
    char dir[256], path[256];
    scratch_unused_file(dir, path, sizeof path, "unit_ipn_umask");
    mode_t mask = umask(0277);
    CHECK(!ipn_store_open(path) && !ipn_store_put("key", "value", 5));
    umask(mask);
    struct stat st;
    CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0400);
    scratch_remove(dir);
}

static void test_retry_write(void)
{
    char dir[256], path[256], temp[264];
    scratch_unused_file(dir, path, sizeof path, "unit_ipn_retry");
    fmt(temp, sizeof temp, "%s.tmp", path);
    CHECK(!ipn_store_open(path));
    CHECK(!ipn_store_put("hostname", "saved", 5));
    CHECK(!mkdir(temp, 0700));
    CHECK(ipn_store_put("hostname", "changed", 7) == -1);
    CHECK_STR(ipn_store_get("hostname", NULL), "saved");
    CHECK(!rmdir(temp));
    CHECK(!ipn_store_put("hostname", "changed", 7));
    CHECK(!ipn_store_open(path));
    CHECK_STR(ipn_store_get("hostname", NULL), "changed");
    scratch_remove(dir);
}

static void test_memory_store(void)
{
    CHECK(ipn_store_open("mem:") == 0);
    CHECK(ipn_store_put("key", "secret", 6) == 0);
    size_t len;
    const char *value = ipn_store_get("key", &len);
    CHECK(value && len == 6 && !memcmp(value, "secret", len));
    CHECK(ipn_store_put("key", "new", 3) == 0);
    CHECK_STR(ipn_store_get("key", NULL), "new");
    CHECK(ipn_store_put("key", NULL, 0) == 0);
    CHECK(ipn_store_get("key", NULL) == NULL);
    CHECK(ipn_store_put("key", "secret", 6) == 0);
    /* mem.New ignores the suffix, including paths too long for a file store. */
    char state[512] = "mem:ignored/";
    memset(state + 12, 'x', sizeof state - 13);
    state[sizeof state - 1] = 0;
    CHECK(ipn_store_open(state) == 0);
    CHECK(ipn_store_get("key", NULL) == NULL);
    CHECK(ipn_store_put("key", "fresh", 5) == 0);
    CHECK_STR(ipn_store_get("key", NULL), "fresh");
    /* The byte budget bounds the store, without a separate entry-count limit. */
    for (unsigned i = 0; i < 100; i++) {
        char key[16];
        fmt(key, sizeof key, "entry-%u", i);
        CHECK(!ipn_store_put(key, "value", 5));
    }
    CHECK_STR(ipn_store_get("entry-99", NULL), "value");
}

/* A batch applies all its writes or none: one that does not fit undoes those before it. */
static void test_batch_rollback(void)
{
    static char big[IPN_STATE_MAX];
    const struct ipn_store_write writes[] = {{"a", "new", 3}, {"b", big, sizeof big}};
    CHECK(ipn_store_open("mem:") == 0);
    CHECK(ipn_store_put("a", "old", 3) == 0);
    CHECK(ipn_store_put_batch(writes, 2) == -1);
    CHECK_STR(ipn_store_get("a", NULL), "old");
    CHECK(ipn_store_get("b", NULL) == NULL);
    CHECK(ipn_store_put_batch(writes, 1) == 0);
    CHECK_STR(ipn_store_get("a", NULL), "new");
}

static void test_unknown_prefs(void)
{
    static char saved[12000], merged[12000];
    size_t head = fmt(saved, sizeof saved, "{\"Hostname\":\"old\",\"Future\":{\"Large\":\"");
    memset(saved + head, 'x', 10000);
    strcpy(saved + head + 10000, "\"}}");
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_INPUT);
    CHECK(ipn_prefs_parse(&p, NULL, saved, strlen(saved)) == 0);
    CHECK_STR(p.hostname, "old");
    const char fresh[] = "{\"Hostname\":\"new\"}";
    size_t n = ipn_prefs_preserve(merged, sizeof merged - 1, saved, strlen(saved), fresh,
                                  sizeof fresh - 1);
    CHECK(n == strlen(saved));
    merged[n] = 0;
    CHECK(!strncmp(merged, "{\"Hostname\":\"new\",", strlen("{\"Hostname\":\"new\",")));
    CHECK_STR(strstr(merged, "\"Future\""), strstr(saved, "\"Future\""));
    const char pretty[] = "{\n\t\"Hostname\": \"new\"\n}";
    n = ipn_prefs_preserve(merged, sizeof merged - 1, saved, strlen(saved), pretty,
                           sizeof pretty - 1);
    CHECK(n != (size_t)-1 && n < sizeof merged);
    merged[n] = 0;
    CHECK(strstr(merged, "\n\t\"Hostname\": \"new\",\n\t\"Future\":{\"Large\":\""));
    CHECK(strstr(merged, "\n\t\t\"Large\"") == NULL);
    char bounded[64];
    memset(bounded, '!', sizeof bounded);
    CHECK(ipn_prefs_preserve(bounded, sizeof bounded - 1, saved, strlen(saved), fresh,
                             sizeof fresh - 1) == (size_t)-1);
    CHECK(bounded[sizeof bounded - 1] == '!');
}

static void test_prefs_order(void)
{
    const char saved[] = "{\"AutoUpdate\":{\"Apply\":null,\"Check\":true},\"Config\":null}";
    const char fresh[] = "{\"OperatorUser\":\"root\",\"ProfileName\":\"hello\","
                         "\"AutoUpdate\":{\"Check\":false,\"Apply\":null},\"Config\":null}";
    char merged[256];
    size_t n = ipn_prefs_preserve(merged, sizeof merged - 1, saved, sizeof saved - 1, fresh,
                                  sizeof fresh - 1);
    CHECK(n != (size_t)-1);
    merged[n] = 0;
    CHECK_STR(merged, fresh);
}

/* The reference's state file loads, and rewriting it reproduces it byte for byte. */
static void test_store(void)
{
    static char want[8192], got[8192], dir[256], path[256];
    size_t n = read_file("test/testdata/ref-state.json", want, sizeof want);
    scratch_unused_file(dir, path, sizeof path, "unit_ipn_state");
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0 && write(fd, want, n) == (ssize_t)n);
    close(fd);

    CHECK(ipn_store_open(path) == 0);
    size_t len;
    const char *current = ipn_store_get("_current-profile", &len);
    CHECK(current && len == 12 && !strcmp(current, "profile-32c6"));
    const char *mk = ipn_store_get("_machinekey", &len);
    CHECK(mk && !strncmp(mk, "privkey:d8bdb271", 16) && len == 72);
    CHECK(ipn_store_put("zz-extra", "x", 1) == 0);
    CHECK(ipn_store_put("zz-extra", NULL, 0) == 0);
    CHECK(read_file(path, got, sizeof got) == n && !memcmp(got, want, n));

    /* The profile's prefs round-trip through the table, tab-indented. */
    const char *saved = ipn_store_get(current, &len);
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_INPUT);
    CHECK(ipn_prefs_parse(&p, NULL, saved, len) == 0);
    CHECK(p.want_running && !p.corp_dns && p.netfilter_mode == 0 && !strcmp(p.hostname, "node0"));
    CHECK(p.persist.present && p.persist.user_profile.id == 123 &&
          !strcmp(p.persist.node_id, "TESTCTRL00000001"));
    static char compact[4096], indented[8192];
    struct json_w w;
    json_w_init(&w, compact, sizeof compact);
    ipn_prefs_write(&w, &p, IPN_PREFS_RAW, NULL);
    CHECK(!w.overflow);
    size_t m = json_indent(indented, sizeof indented, compact, w.len, "\t");
    CHECK(m == len && !memcmp(indented, saved, len));
    scratch_remove(dir);
}

/* Deleting a profile drops its index entry whatever its members hold. */
static void test_profile_delete(void)
{
    char dir[256], path[256];
    scratch_unused_file(dir, path, sizeof path, "unit_ipn_profiles");
    CHECK(ipn_store_open(path) == 0);
    static const char profiles[] =
        "{\"aaaa\":{\"Name\":\"\\\"bbbb\\\":{}}\",\"N\":{\"x\":[1]}},\"bbbb\":{\"Name\":\"b\"},"
        "\"cccc\":{\"Name\":\"c\"}}";
    CHECK(ipn_store_put("_profiles", profiles, sizeof profiles - 1) == 0);
    CHECK(ipn_store_put("profile-bbbb", "{}", 2) == 0);
    CHECK(ipn_store_put("_current-profile", "profile-bbbb", 12) == 0);
    ipn_profile_delete("profile-bbbb");
    size_t n;
    const char *got = ipn_store_get("_profiles", &n);
    static const char want[] =
        "{\"aaaa\":{\"Name\":\"\\\"bbbb\\\":{}}\",\"N\":{\"x\":[1]}},\"cccc\":{\"Name\":\"c\"}}";
    CHECK(n == sizeof want - 1 && !memcmp(got, want, n));
    CHECK(!ipn_store_get("profile-bbbb", NULL));
    CHECK_STR(ipn_store_get("_current-profile", NULL), "profile-bbbb");
    ipn_profile_delete("profile-aaaa");
    ipn_profile_delete("profile-cccc");
    got = ipn_store_get("_profiles", &n);
    CHECK(n == 2 && !memcmp(got, "{}", 2));
    scratch_remove(dir);
}

/* What the reference CLI sends for "tailscale down" sets WantRunning alone. */
static void test_masked(void)
{
    static const char down[] =
        "{\"ControlURL\":\"\",\"RouteAll\":false,\"ExitNodeID\":\"\",\"ExitNodeIP\":\"\","
        "\"InternalExitNodePrior\":\"\",\"ExitNodeAllowLANAccess\":false,\"CorpDNS\":false,"
        "\"RunSSH\":false,"
        "\"RunWebClient\":false,\"WantRunning\":false,\"LoggedOut\":false,\"ShieldsUp\":false,"
        "\"AdvertiseTags\":null,"
        "\"Hostname\":\"\",\"NotepadURLs\":false,\"AdvertiseRoutes\":null,\"AdvertiseServices\":"
        "null,\"Sync\":null,"
        "\"NoSNAT\":false,\"NetfilterMode\":0,\"AutoUpdate\":{\"Check\":false,\"Apply\":null},"
        "\"AppConnector\":{\"Advertise\":false},\"PostureChecking\":false,\"NetfilterKind\":\"\","
        "\"RemoteConfig\":false,"
        "\"DriveShares\":null,\"Config\":null,\"WantRunningSet\":true}";
    struct ipn_prefs p;
    ipn_prefs_mask mask = {0}, want = {0};
    memset(&p, 0, sizeof p);
    CHECK(ipn_prefs_parse(&p, mask, down, sizeof down - 1) == 0);
    want[IPF_WANT_RUNNING] = 1;
    CHECK(!memcmp(mask, want, sizeof mask));
    /* Our CLI writes the same bytes. */
    static char out[4096];
    struct json_w w;
    json_w_init(&w, out, sizeof out);
    ipn_prefs_write(&w, &p, IPN_PREFS_RAW, mask);
    CHECK(w.len == sizeof down - 1 && !memcmp(out, down, w.len));
    CHECK(ipn_prefs_parse(&p, mask, "{\"WantRunning\":\"yes\"}", 21) == -1);
}

int main(void)
{
    test_full_arena();
    test_invalid_store();
    test_missing_parents();
    test_stale_temp();
    test_umask();
    test_retry_write();
    test_memory_store();
    test_batch_rollback();
    test_unknown_prefs();
    test_prefs_order();
    test_store();
    test_masked();
    test_profile_delete();
    return 0;
}
