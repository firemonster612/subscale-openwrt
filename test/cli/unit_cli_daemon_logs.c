/* A logtap stream from a full daemon, consumed by either CLI build, and a stream line past
 * the CLI's 16 KiB limit, which ends the stream with "line too long". */
#define _GNU_SOURCE
#include "../support/fake_localapi.h"
#include "cli_child.h"
#include <string.h>

static void entries(void)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "daemon-logs");
    struct cli_child cli;
    char *args[] = {"tailscale", api.flag, "debug", "daemon-logs", "--time", "--verbose=1"};
    cli_child_start(&cli, 6, args, CLI_STDOUT);
    static const char head[] = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
                               "{\"text\":\" [logtap connected]\\n\"}\n"
                               "{\"UserBugReportTailnetLockStatus\":\"";
    static const char after[] =
        "\"}\n"
        "{\"logtail\":{\"client_time\":\"2026-11-23T12:00:00Z\"},\"v\":1,\"text\":\" hello \\t\"}\n"
        "{\"v\":2,\"text\":\"too verbose\"}\n"
        "{\"text\":\" \\n\"}\n";
    enum {
        RECORD_BYTES = 110 * 1024
    };
    static char response[sizeof head - 1 + RECORD_BYTES + sizeof after];
    memcpy(response, head, sizeof head - 1);
    memset(response + sizeof head - 1, 'x', RECORD_BYTES);
    memcpy(response + sizeof head - 1 + RECORD_BYTES, after, sizeof after);
    CHECK(fake_localapi_answer(&api, "GET /localapi/v0/logtap HTTP/1.1\r\n", response));
    char result[1024];
    CHECK(cli_child_finish(&cli, result, sizeof result) == 1);
    CHECK_STR(result, "[logtap connected]\n2026-11-23T12:00:00Z hello\n");
    fake_localapi_close(&api);
}

static void oversized_line(void)
{
    static const char head[] = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"text\":\"";
    static char response[sizeof head + 17000];
    memcpy(response, head, sizeof head - 1);
    memset(response + sizeof head - 1, 'x', 17000);
    struct fake_localapi api;
    fake_localapi_open(&api, "daemon-logs-long");
    struct cli_child cli;
    char *args[] = {"tailscale", api.flag, "debug", "daemon-logs"};
    cli_child_start(&cli, 4, args, CLI_STDOUT | CLI_STDERR);
    CHECK(fake_localapi_answer(&api, "GET /localapi/v0/logtap HTTP/1.1\r\n", response));
    char result[256];
    CHECK(cli_child_finish(&cli, result, sizeof result) == 1);
    CHECK_STR(result, "line too long\n");
    fake_localapi_close(&api);
}

int main(void)
{
    entries();
    oversized_line();
    return 0;
}
