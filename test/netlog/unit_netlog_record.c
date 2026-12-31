/* Audit windows merge bidirectional packet and byte counts and encode ordered JSON. */
#include "../support/check.h"
#include "base/netaddr.h"
#include "netlog/netlog_record.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <string.h>
#include <time.h>

static struct netlog_record record;

static int count(const struct netlog_connection *conn, unsigned packets, size_t bytes, int receive)
{
    struct netlog_flow *flow = netlog_record_reserve(&record, conn, NULL, NULL, NULL);
    if (!flow)
        return -1;
    netlog_flow_count(flow, packets, bytes, receive);
    return 0;
}

int main(void)
{
    struct netlog_connection conn = {.proto = 17, .traffic = NETLOG_VIRTUAL};
    CHECK(!netaddr_parse_port(&conn.src, "100.64.0.1:12345"));
    CHECK(!netaddr_parse_port(&conn.dst, "[fd7a:115c:a1e0::2]:53"));
    netlog_record_begin(&record, (struct timespec){.tv_sec = 1, .tv_nsec = 200000000});
    CHECK(!count(&conn, 1, 28, 0));
    CHECK(!count(&conn, 2, 300, 1));
    CHECK(!count(&conn, 1, 42, 0));

    char json[512];
    struct json_w w;
    json_w_init(&w, json, sizeof json);
    json_obj(&w);
    netlog_record_json(&w, &record, (struct timespec){.tv_sec = 6, .tv_nsec = 200000000});
    json_obj_end(&w);
    const char want[] =
        "{\"nodeId\":\"\",\"start\":\"1970-01-01T00:00:01.2Z\",\"end\":\"1970-01-01T00:00:06.2Z\","
        "\"virtualTraffic\":[{\"proto\":17,\"src\":\"100.64.0.1:12345\",\"dst\":\"[fd7a:115c:a1e0::"
        "2]:53\","
        "\"txPkts\":2,\"txBytes\":70,\"rxPkts\":2,\"rxBytes\":300}]}";
    CHECK(!w.overflow && w.len == strlen(want) && !memcmp(json, want, w.len));
    netlog_record_begin(&record, (struct timespec){.tv_sec = 7});
    for (size_t i = 0; i < NETLOG_FLOWS; i++) {
        conn.src.port++;
        CHECK(!count(&conn, 1, 28, 0));
    }
    CHECK(!count(&conn, 1, 28, 0));
    conn.src.port++;
    CHECK(count(&conn, 1, 28, 0) == -1);
    netlog_record_begin(&record, (struct timespec){.tv_sec = 8});
    CHECK(!count(&conn, 1, 28, 0));
    return 0;
}
