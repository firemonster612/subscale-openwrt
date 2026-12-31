/* A policy reload logs its settings during a syspolicy component logging window. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/log.h"
#include "base/loop.h"
#include "ipn/ipn_policy.h"
#include "localapi/localapi.h"
#include "localapi_client.h"
#include <stddef.h>
#include <string.h>
#include <unistd.h>

static unsigned policy_logs;
static void listen_log(const char *line, size_t n)
{
    static const char want[] = "syspolicy: JSONFile (Device)(\"Hostname\") = router\n";
    policy_logs += n == sizeof want - 1 && !memcmp(line, want, n);
}

static void request(const char *path, const char *req, const char *want)
{
    char response[2048];
    int fd = localapi_test_dial(path, 0);
    localapi_test_until(fd, req, want, response, sizeof response);
    close(fd);
}

int main(void)
{
    char dir[80], policy[108], api[108];
    scratch_unused_file(dir, policy, sizeof dir, "policy");
    CHECK(fmt(api, sizeof api, "%s/api", dir) < sizeof api);
    write_file(policy, "{\"Hostname\":\"router\"}");
    ipn_policy_load(policy);
    CHECK(!loop_init() && !localapi_listen(api));
    log_printf_tap(listen_log);
    request(api,
            "POST /localapi/v0/component-debug-logging?component=syspolicy&secs=60 "
            "HTTP/1.1\r\n\r\n",
            "\"Error\":\"\"");
    request(api, "GET /localapi/v0/policy/ HTTP/1.1\r\n\r\n", "\"router\"");
    CHECK(!policy_logs);
    request(api, "POST /localapi/v0/policy/ HTTP/1.1\r\n\r\n", "\"router\"");
    CHECK(policy_logs == 1);
    request(api,
            "POST /localapi/v0/component-debug-logging?component=syspolicy&secs=0 "
            "HTTP/1.1\r\n\r\n",
            "\"Error\":\"\"");
    request(api, "POST /localapi/v0/policy/ HTTP/1.1\r\n\r\n", "\"router\"");
    CHECK(policy_logs == 1);
    scratch_remove(dir);
    return 0;
}
