/* serve-config from an operator: a config that serves a path waits for the sudo admin check,
 * then applies the body the operator sent. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "../support/scratch.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "base/key.h"
#include "base/loop.h"
#include "ipn/ipn.h"
#include "localapi/localapi.h"
#include "localapi_client.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static struct netmap nm;
static uint8_t arena[16384];

const struct netmap *__wrap_ipn_netmap(void)
{
    return &nm;
}
WRAP_STUB(ipn_netmap);

static void load_map(void)
{
    char key[KEY_NODE_TEXT_MAX], json[512];
    struct node_public k = {{0x40}};
    key_node_text(key, &k);
    size_t n = fmt(json, sizeof json,
                   "{\"Node\":{\"ID\":1,\"User\":1,\"Name\":\"self.ts.net.\",\"Key\":\"%s\","
                   "\"Addresses\":[\"100.64.0.1/32\"]},"
                   "\"UserProfiles\":[{\"ID\":1,\"LoginName\":\"one@example.com\"}]}",
                   key);
    netmap_fixture(&nm, arena, sizeof arena, json, n);
}

/* Sends request as uid on a fresh connection; the reply must contain want. */
static void expect(const char *path, uid_t uid, const char *request, const char *want)
{
    char buf[4096];
    int fd = localapi_test_dial(path, uid);
    localapi_test_until(fd, request, want, buf, sizeof buf);
    close(fd);
}

/* The body survives the deferral: ipn takes the config, rather than the handler refusing it
 * as undecodable. */
static void operator_serves_a_path(const char *path, const char *dir)
{
    static const char prefs[] = "{\"OperatorUserSet\":true,\"OperatorUser\":\"nobody\"}";
    char request[1024], config[256];
    fmt(request, sizeof request,
        "PATCH /localapi/v0/prefs HTTP/1.1\r\nContent-Length: %zu\r\n\r\n%s", strlen(prefs), prefs);
    expect(path, 0, request, "200 OK");
    size_t n = fmt(config, sizeof config,
                   "{\"TCP\":{\"443\":{\"HTTPS\":true}},\"Web\":{\"self.ts.net:443\":"
                   "{\"Handlers\":{\"/\":{\"Path\":\"%s\"}}}}}",
                   dir);
    fmt(request, sizeof request,
        "POST /localapi/v0/serve-config HTTP/1.1\r\nContent-Length: %zu\r\n\r\n%s", n, config);
    expect(path, 65534, request, "200 OK"); /* not "decoding config" */
}

int main(void)
{
    CHECK(geteuid() == 0);
    char dir[64], path[96], sudo[96];
    scratch_dir(dir, sizeof dir, "localapi-serve");
    CHECK(!chmod(dir, 0755)); /* the operator connects too */
    fmt(sudo, sizeof sudo, "%s/sudo", dir);
    write_file(sudo, "#!/bin/sh\nexit 0\n"); /* the operator may run sudo tailscale */
    CHECK(!chmod(sudo, 0755));
    CHECK(!setenv("PATH", dir, 1));
    fmt(path, sizeof path, "%s/api", dir);
    load_map();
    CHECK(loop_init() == 0 && ipn_init("mem:", -1, NULL) == 0 && localapi_listen(path) == 0);
    operator_serves_a_path(path, dir);
    localapi_close();
    scratch_remove(dir);
    return 0;
}
