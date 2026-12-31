/* Verify policy replacement, compaction, nil deltas and fail-closed table limits. */
#include "../support/check.h"
#include "base/fmt.h"
#include "netmap/netmap.h"
#include "netmap/netmap_ssh.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

static struct netmap map;
static uint8_t arena[256 * 1024];
static char input[128 * 1024];
static void apply(const char *s)
{
    for (size_t i = 0; i < strlen(s); i++)
        CHECK(!netmap_feed(&map, (const uint8_t *)s + i, 1));
    int result = netmap_end(&map);
    if (result != 1 && result != 0)
        fd_printf(2, "policy parse %d: %.160s\n", result, s);
    CHECK(result >= 0);
}
static void assert_policy(const char *want)
{
    size_t n;
    const char *p = netmap_ssh_policy(&map, &n);
    CHECK(n == strlen(want) && !memcmp(p, want, n));
}
static void write_table(struct json_w *w, const char *table, unsigned count)
{
    int users = !strcmp(table, "sshUsers"), rec = !strcmp(table, "recorders");
    if (rec) {
        json_key(w, "action");
        json_obj(w);
    }
    json_key(w, table);
    if (users)
        json_obj(w);
    else
        json_arr(w);
    for (unsigned i = 0; i < count; i++) {
        char key[32];
        fmt(key, sizeof key, "user%u", i);
        if (users)
            json_key_str(w, key, "alice");
        else if (!strcmp(table, "principals")) {
            json_obj(w);
            json_key(w, "any");
            json_bool(w, 1);
            json_obj_end(w);
        } else
            json_str(w, rec ? "100.64.0.1:80" : key, strlen(rec ? "100.64.0.1:80" : key));
    }
    if (users)
        json_obj_end(w);
    else
        json_arr_end(w);
    if (rec)
        json_obj_end(w);
}

static void table_cap(const char *table, unsigned cap)
{
    for (unsigned extra = 0; extra < 2; extra++) {
        struct json_w w;
        json_w_init(&w, input, sizeof input - 1);
        json_obj(&w);
        json_key(&w, "SSHPolicy");
        json_obj(&w);
        json_key(&w, "rules");
        json_arr(&w);
        unsigned rules = !strcmp(table, "rules") ? cap + extra : 1;
        for (unsigned r = 0; r < rules; r++) {
            json_obj(&w);
            if (strcmp(table, "rules") != 0) {
                write_table(&w, table, cap + extra);
            }
            json_obj_end(&w);
        }
        json_arr_end(&w);
        json_obj_end(&w);
        json_obj_end(&w);
        CHECK(!w.overflow);
        input[w.len] = 0;
        apply(input);
        CHECK(netmap_ssh_overflow(&map) == (int)extra);
    }
}
static void control_clock(void)
{
    netmap_init(&map, arena, sizeof arena);
    netmap_set_time(&map, 1700000000, 900000000);
    struct gotime local = {.sec = GO_UNIX_OFFSET + 1700000001, .nsec = 100000000};
    CHECK(netmap_control_now(&map, local).sec == local.sec);
    apply("{\"Node\":{},\"ControlTime\":\"2020-08-03T00:00:00.2Z\"}");
    struct gotime server;
    CHECK(!gotime_parse(&server, "2020-08-03T00:00:00.4Z", 22));
    struct gotime adjusted = netmap_control_now(&map, local);
    CHECK(adjusted.sec == server.sec && adjusted.nsec == server.nsec);
    netmap_set_time(&map, 1700000001, 100000000);
    apply("{\"KeepAlive\":true,\"ControlTime\":\"2020-08-03T00:00:00.9Z\"}");
    adjusted = netmap_control_now(&map, local);
    CHECK(adjusted.sec == server.sec && adjusted.nsec == 900000000);
}
int main(void)
{
    control_clock();
    netmap_init(&map, arena, sizeof arena);
    apply("{\"Node\":{},\"SSHPolicy\":{\"rules\":[]}}");
    assert_policy("{\"rules\":[]}");
    for (unsigned i = 0; i < 20; i++) {
        apply(i % 2 ? "{}" : "{\"SSHPolicy\":null}");
        assert_policy("{\"rules\":[]}");
    }
    table_cap("rules", SSH_POLICY_RULES);
    table_cap("principals", SSH_POLICY_PRINCIPALS);
    table_cap("sshUsers", SSH_POLICY_USERS);
    table_cap("acceptEnv", SSH_POLICY_ENV);
    table_cap("recorders", SSH_POLICY_RECORDERS);
    assert_policy("");
    apply("{}");
    assert_policy("");
    apply("{\"SSHPolicy\":{\"rules\":[]}}");
    CHECK(!netmap_ssh_overflow(&map));
    apply("{\"KeepAlive\":true,\"SSHPolicy\":{\"rules\":[{}]}}");
    assert_policy("{\"rules\":[]}");
    CHECK(!netmap_feed(&map, (const uint8_t *)"{\"SSHPolicy\":{", 14));
    CHECK(netmap_end(&map) == NETMAP_INVALID);
    CHECK(netmap_ssh_overflow(&map));
    assert_policy("");
    apply("{\"SSHPolicy\":{\"rules\":[]}}");
    struct json_w w;
    json_w_init(&w, input, sizeof input - 1);
    json_obj(&w);
    json_key(&w, "SSHPolicy");
    json_obj(&w);
    json_key(&w, "unknown");
    json_arr(&w);
    for (unsigned i = 0; i < SSH_POLICY_MAX; i++)
        json_i64(&w, 1);
    json_arr_end(&w);
    json_obj_end(&w);
    json_obj_end(&w);
    CHECK(!w.overflow);
    input[w.len] = 0;
    apply(input);
    CHECK(netmap_ssh_overflow(&map));
    assert_policy("");
    apply("{\"SSHPolicy\":{\"rules\":[]}}");
    return 0;
}
