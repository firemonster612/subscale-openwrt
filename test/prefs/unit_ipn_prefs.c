/* The Prefs codec at its public interface: every struct member has a schema row, JSON
 * round trips, MaskedPrefs masks, raw value checks and preserved unknown members. */
#include "../support/check.h"
#include "base/fmt.h"
#include "prefs/ipn_prefs.h"
#include "prefs/ipn_prefs_internal.h"
#include "proto/json_write.h"
#include "routes_fixture.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* A struct ipn_prefs member without a schema row is never written to the state file or
 * LocalAPI. Every byte the rows do not cover must be padding: a run shorter than 8 that
 * ends where an int64_t member or the struct ends. */
static void schema_covers_struct(void)
{
    uint8_t covered[sizeof(struct ipn_prefs)] = {0};
    for (unsigned id = 0; id < IPF_COUNT; id++) {
        const struct ipn_pref_field *f = &ipn_pref_fields[id];
        CHECK((size_t)f->off + f->size <= sizeof covered);
        memset(covered + f->off, 1, f->size);
    }
    for (size_t i = 0; i < sizeof covered;) {
        size_t start = i;
        while (i < sizeof covered && !covered[i])
            i++;
        CHECK(i - start < 8 && (i - start == 0 || i % 8 == 0));
        while (i < sizeof covered && covered[i])
            i++;
    }
}

static size_t write(const struct ipn_prefs *p, const uint8_t *mask, char *out, size_t cap)
{
    struct json_w w;
    json_w_init(&w, out, cap - 1);
    ipn_prefs_write(&w, p, IPN_PREFS_RAW, mask);
    CHECK(!w.overflow);
    out[w.len] = 0;
    return w.len;
}

static void round_trip(void)
{
    static char text[IPN_PREFS_JSON], again[IPN_PREFS_JSON];
    struct ipn_prefs p, q;
    ipn_prefs_default(&p, IPN_ROUTES_COMMITTED);
    const char edit[] = "{\"Hostname\":\"router\",\"RouteAll\":true,\"NetfilterMode\":1,"
                        "\"AdvertiseRoutes\":[\"10.0.0.0/8\"],\"AutoUpdate\":{\"Apply\":false}}";
    CHECK(!ipn_prefs_parse(&p, NULL, edit, sizeof edit - 1));
    size_t n = write(&p, NULL, text, sizeof text);
    CHECK(strstr(text, "\"Hostname\":\"router\""));
    CHECK(strstr(text, "\"AutoUpdate\":{\"Check\":true,\"Apply\":false}"));
    ipn_prefs_default(&q, IPN_ROUTES_STAGED);
    CHECK(!ipn_prefs_parse(&q, NULL, text, n));
    CHECK(write(&q, NULL, again, sizeof again) == n && !memcmp(text, again, n));
}

static void key_spellings(void)
{
    static const char node[] =
        "privkey:AbCdEf0123456789abcdef0123456789ABCDEF0123456789aBcDeF0123456789";
    static const char lock[] =
        "nlpriv:aBcDeF0123456789abcdef0123456789ABCDEF0123456789AbCdEf0123456789"
        "aBcDeF0123456789abcdef0123456789ABCDEF0123456789AbCdEf0123456789";
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_STAGED);
    char saved[512];
    size_t n = fmt(saved, sizeof saved,
                   "{\"Config\":{\"PrivateNodeKey\":\"%s\","
                   "\"NetworkLockKey\":\"%s\"}}",
                   node, lock);
    CHECK(n < sizeof saved && !ipn_prefs_parse_saved(&p, saved, n));
    char out[IPN_PREFS_JSON];
    write(&p, NULL, out, sizeof out);
    CHECK(strstr(out, "privkey:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"));
    CHECK(strstr(out,
                 "nlpriv:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
                 "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"));
}

/* Inside AutoUpdate (a mask object) a mark selects one member; elsewhere the whole pref. */
static void masks(void)
{
    ipn_prefs_mask mask = {0};
    ipn_prefs_mark(mask, IPF_AUTO_UPDATE_APPLY);
    CHECK(mask[IPF_AUTO_UPDATE_APPLY] && !mask[IPF_AUTO_UPDATE_CHECK] && !mask[IPF_AUTO_UPDATE]);
    memset(mask, 0, sizeof mask);
    ipn_prefs_mark(mask, IPF_APP_CONNECTOR_ADVERTISE);
    CHECK(mask[IPF_APP_CONNECTOR] && mask[IPF_APP_CONNECTOR_ADVERTISE]);
    CHECK(!mask[IPF_POSTURE_CHECKING]);

    /* MaskedPrefs ends with a "<Name>Set" per selected pref, nested inside AutoUpdate. */
    memset(mask, 0, sizeof mask);
    ipn_prefs_mark(mask, IPF_WANT_RUNNING);
    ipn_prefs_mark(mask, IPF_AUTO_UPDATE_APPLY);
    ipn_prefs_mark(mask, IPF_APP_CONNECTOR_ADVERTISE);
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_STAGED);
    char out[IPN_PREFS_JSON];
    size_t n = write(&p, mask, out, sizeof out);
    static const char tail[] =
        ",\"WantRunningSet\":true,\"AutoUpdateSet\":{\"ApplySet\":true},\"AppConnectorSet\":true}";
    CHECK(n > sizeof tail && !strcmp(out + n - (sizeof tail - 1), tail));
}

/* Prefix lists are stored in canonical form; other raw values must match their type. */
static void raw_values(void)
{
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_STAGED);
    const char routes[] = "{\"AdvertiseRoutes\":[\"fd7a:115c:a1e0:0::/48\"]}";
    CHECK(!ipn_prefs_parse(&p, NULL, routes, sizeof routes - 1));
    CHECK_STR(routes_fixture_get(&p), "[\"fd7a:115c:a1e0::/48\"]");
    const char port[] = "{\"RelayServerPort\":70000}";
    CHECK(ipn_prefs_parse(&p, NULL, port, sizeof port - 1) == -1);
    const char tags[] = "{\"AdvertiseTags\":[1]}";
    CHECK(ipn_prefs_parse(&p, NULL, tags, sizeof tags - 1) == -1);
}

static void invalid_drive_shares(void)
{
    const char *const invalid[] = {"{}", "[1]"};
    struct ipn_prefs p;
    ipn_prefs_mask mask = {0};
    for (size_t i = 0; i < sizeof invalid / sizeof *invalid; i++) {
        char patch[64];
        size_t n =
            fmt(patch, sizeof patch, "{\"DriveShares\":%s,\"DriveSharesSet\":true}", invalid[i]);
        ipn_prefs_clear(&p, IPN_ROUTES_STAGED);
        CHECK(ipn_prefs_parse(&p, mask, patch, n) == -1);
        CHECK(ipn_prefs_parse_saved(&p, patch, n) == -1);
    }
}

static void saved_drive_shares(void)
{
    char bookmark[2049], shares[4096], saved[sizeof shares + 32];
    memset(bookmark, 'A', sizeof bookmark - 1);
    bookmark[sizeof bookmark - 1] = 0;
    struct json_w w;
    json_w_init(&w, shares, sizeof shares - 1);
    json_arr(&w);
    for (unsigned i = 0; i < 16; i++) {
        char name[16];
        fmt(name, sizeof name, "share%02u", i);
        json_obj(&w);
        json_key_str(&w, "name", name);
        json_key_str(&w, "path", "/srv/documents");
        json_key_str(&w, "who", "root");
        if (i == 15)
            json_key_str(&w, "bookmarkData", bookmark);
        json_obj_end(&w);
    }
    json_arr_end(&w);
    CHECK(!w.overflow);
    shares[w.len] = 0;
    size_t n = fmt(saved, sizeof saved, "{\"DriveShares\":%s}", shares);
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_STAGED);
    CHECK(!ipn_prefs_parse_saved(&p, saved, n));
    static char out[IPN_PREFS_JSON];
    write(&p, NULL, out, sizeof out);
    CHECK(strstr(out, shares));
}

/* Members this version does not know survive a rewrite of the saved prefs. */
static void preserve_unknown(void)
{
    const char saved[] = "{\"WantRunning\":false,\"FutureKnob\":[1,2]}";
    const char fresh[] = "{\"WantRunning\":true}";
    char merged[256];
    size_t n = ipn_prefs_preserve(merged, sizeof merged - 1, saved, sizeof saved - 1, fresh,
                                  sizeof fresh - 1);
    CHECK(n && n < sizeof merged);
    merged[n] = 0;
    CHECK(strstr(merged, "\"WantRunning\":true") && strstr(merged, "\"FutureKnob\":[1,2]"));
}

/* The two exit routes join the subnets only while all of them fit IPN_MAX_ROUTES, so the
 * saved prefs always parse again. */
static void exit_routes_limit(void)
{
    static struct ipn_prefs p = {.routes_slot = IPN_ROUTES_STAGED};
    static struct ipn_prefs reparsed = {.routes_slot = IPN_ROUTES_INPUT};
    static char before[IPN_ROUTES_JSON + 1], saved[sizeof before + 32];
    for (int subnets = IPN_MAX_ROUTES - 2; subnets <= IPN_MAX_ROUTES - 1; subnets++) {
        size_t n = fmt(before, sizeof before, "[");
        for (int i = 0; i < subnets; i++)
            n += fmt(before + n, sizeof before - n, "%s\"10.%d.%d.0/24\"", i ? "," : "", i >> 8,
                     i & 255);
        fmt(before + n, sizeof before - n, "]");
        routes_fixture_set(&p, before);
        CHECK_STR(routes_fixture_get(&p), before);
        int fits = subnets + 2 <= IPN_MAX_ROUTES;
        CHECK(ipn_prefs_set_advertise_exit(&p, 1) == (fits ? 0 : -1));
        CHECK(ipn_prefs_advertises_exit(&p) == fits);
        CHECK(fits || !strcmp(routes_fixture_get(&p), before));
        size_t len = fmt(saved, sizeof saved, "{\"AdvertiseRoutes\":%s}", routes_fixture_get(&p));
        CHECK(!ipn_prefs_parse(&reparsed, NULL, saved, len));
        CHECK(!ipn_prefs_set_advertise_exit(&p, 0) && !strcmp(routes_fixture_get(&p), before));
    }
}

static void parse_routes(struct ipn_prefs *p, const char *routes)
{
    char json[256];
    size_t n = fmt(json, sizeof json, "{\"AdvertiseRoutes\":%s}", routes);
    ipn_prefs_default(p, IPN_ROUTES_STAGED);
    CHECK(n < sizeof json && !ipn_prefs_parse(p, NULL, json, n));
}

/* Only the two all-addresses prefixes are exit routes: a /0 with address bits set is not. */
static void exit_route_questions(void)
{
    static const struct {
        const char *routes;
        int exit, any_default;
    } cases[] = {
        {"[\"0.0.0.0/0\",\"::/0\"]", 1, 1},
        {"[\"10.0.0.0/8\",\"::/0\",\"0.0.0.0/0\"]", 1, 1},
        {"[\"0.0.0.0/0\"]", 0, 1},
        {"[\"::/0\"]", 0, 1},
        {"[\"10.0.0.0/8\",\"1.2.3.4/0\",\"1::/0\"]", 0, 0},
        {"[]", 0, 0},
        {"null", 0, 0},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        struct ipn_prefs p;
        parse_routes(&p, cases[i].routes);
        CHECK(ipn_prefs_advertises_exit(&p) == cases[i].exit);
        CHECK(ipn_prefs_advertises_default(&p) == cases[i].any_default);
    }
}

/* SetAdvertiseExitNode keeps the subnets in order, drops only the exit routes and appends
 * both; a null list stays null when nothing is added (nil[:0] is nil), others stay arrays. */
static void set_exit_routes(void)
{
    static const struct {
        const char *before;
        int enable;
        const char *after;
    } cases[] = {
        {"[\"10.0.0.0/8\",\"0.0.0.0/0\",\"1.2.3.4/0\",\"::/0\"]", 0,
         "[\"10.0.0.0/8\",\"1.2.3.4/0\"]"},
        {"[\"10.0.0.0/8\",\"::/0\"]", 1, "[\"10.0.0.0/8\",\"0.0.0.0/0\",\"::/0\"]"},
        {"null", 0, "null"},
        {"[]", 0, "[]"},
        {"[\"0.0.0.0/0\",\"::/0\"]", 0, "[]"},
        {"null", 1, "[\"0.0.0.0/0\",\"::/0\"]"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        struct ipn_prefs p;
        parse_routes(&p, cases[i].before);
        CHECK(!ipn_prefs_set_advertise_exit(&p, cases[i].enable));
        char out[IPN_PREFS_JSON], want[256];
        write(&p, NULL, out, sizeof out);
        fmt(want, sizeof want, "\"AdvertiseRoutes\":%s,", cases[i].after);
        CHECK(strstr(out, want));
    }
}

static void write_tags(struct ipn_prefs *p, const char *const *tags, size_t n, int fits)
{
    struct ipn_prefs_list list;
    ipn_prefs_list_start(&list, p, IPF_ADVERTISE_TAGS);
    for (size_t i = 0; i < n; i++)
        ipn_prefs_list_add(&list, tags[i], strlen(tags[i]));
    CHECK(ipn_prefs_list_finish(&list) == (fits ? 0 : -1));
}

/* Lists are read as decoded strings and written back as the JSON the reference saves. */
static void list_strings(void)
{
    static const char *const tags[] = {"tag:b", "tag:<a>"};
    struct ipn_prefs p, q;
    ipn_prefs_default(&p, IPN_ROUTES_COMMITTED);
    ipn_prefs_default(&q, IPN_ROUTES_STAGED);
    CHECK(ipn_prefs_count(&p, IPF_ADVERTISE_TAGS) == 0);
    write_tags(&p, tags, 2, 1);
    char out[IPN_PREFS_JSON], text[16];
    write(&p, NULL, out, sizeof out);
    CHECK(strstr(out, "\"AdvertiseTags\":[\"tag:b\",\"tag:\\u003ca\\u003e\"],"));
    CHECK(ipn_prefs_count(&p, IPF_ADVERTISE_TAGS) == 2);
    size_t cursor = 0;
    CHECK(ipn_prefs_next_string(&p, IPF_ADVERTISE_TAGS, &cursor, text, sizeof text) == 5);
    CHECK_STR(text, "tag:b");
    CHECK(ipn_prefs_next_string(&p, IPF_ADVERTISE_TAGS, &cursor, text, 7) == -1);
    CHECK(!ipn_prefs_same_text(&p, &q, IPF_ADVERTISE_TAGS));
    ipn_prefs_copy(&q, &p, IPF_ADVERTISE_TAGS);
    CHECK(ipn_prefs_same_text(&p, &q, IPF_ADVERTISE_TAGS));

    /* An empty list is null, and a list that does not fit leaves null, never a fragment. */
    write_tags(&p, tags, 0, 1);
    write(&p, NULL, out, sizeof out);
    CHECK(strstr(out, "\"AdvertiseTags\":null,"));
    static const char *const many[64] = {[0 ... 63] = "tag:abc"};
    write_tags(&p, many, 64, 0);
    CHECK(ipn_prefs_count(&p, IPF_ADVERTISE_TAGS) == 0);
}

/* Fields picked at run time are read and written by id; a string that does not fit is
 * refused and the field keeps its value. */
static void scalar_access(void)
{
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_STAGED);
    ipn_prefs_set_bool(&p, IPB_SHIELDS_UP, 2);
    CHECK(p.shields_up == 1 && ipn_prefs_get_bool(&p, IPB_SHIELDS_UP));
    CHECK(ipn_prefs_get_opt(&p, IPO_NO_STATEFUL_FILTERING) == OPT_TRUE);
    ipn_prefs_set_opt(&p, IPO_AUTO_UPDATE_APPLY, OPT_FALSE);
    CHECK(p.auto_update.apply == OPT_FALSE);
    CHECK(!ipn_prefs_set_str(&p, IPS_PROFILE_NAME, "home"));
    CHECK_STR(ipn_prefs_get_str(&p, IPS_PROFILE_NAME), "home");
    char long_name[sizeof p.profile_name + 1];
    memset(long_name, 'x', sizeof long_name - 1);
    long_name[sizeof long_name - 1] = 0;
    CHECK(ipn_prefs_set_str(&p, IPS_PROFILE_NAME, long_name) == -1);
    CHECK_STR(p.profile_name, "home");
}

int main(void)
{
    schema_covers_struct();
    scalar_access();
    list_strings();
    exit_route_questions();
    set_exit_routes();
    round_trip();
    key_spellings();
    masks();
    raw_values();
    saved_drive_shares();
    invalid_drive_shares();
    preserve_unknown();
    exit_routes_limit();
    return 0;
}
