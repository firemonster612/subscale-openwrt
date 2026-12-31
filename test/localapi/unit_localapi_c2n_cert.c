/* Certificate status on the c2n wire distinguishes missing and unusable pairs. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "acme/acme_pair.h"
#include "acme/acme_store.h"
#include "base/fmt.h"
#include "localapi/localapi.h"
#include <stdint.h>
#include <string.h>
#include <unistd.h>

static void status(const char *domain, const char *want)
{
    uint8_t request[256];
    size_t n = fmt((char *)request, sizeof request,
                   "GET /tls-cert-status?domain=%s HTTP/1.1\r\nHost: unused\r\n\r\n", domain);
    struct ipn_c2n_reply res = localapi_c2n(request, n);
    size_t len = res.len;
    const char *reply = res.body;
    const char head[] = "HTTP/1.1 200 OK\r\nConnection: close\r\n"
                        "Content-Type: application/json\r\n\r\n";
    CHECK(reply && len == sizeof head - 1 + strlen(want));
    CHECK(!memcmp(reply, head, sizeof head - 1));
    CHECK(!memcmp(reply + sizeof head - 1, want, strlen(want)));
    localapi_c2n_release();
}

int main(void)
{
    char dir[1024], path[1200];
    scratch_dir(dir, sizeof dir, "c2n-cert");
    acme_store_init(dir, "mem:");
    status("node.ts.net", "{\"Error\":\"no certificate\",\"Missing\":true}\n");
    status("bad%2Fname.ts.net", "{\"Error\":\"invalid domain \\\"bad/name.ts.net\\\"\"}\n");
    static const struct acme_pair invalid = {
        .cert = "invalid", .cert_len = 7, .key = "invalid", .key_len = 7};
    CHECK(!acme_store_write("node.ts.net", &invalid));
    status("node.ts.net", "{\"Error\":\"cert expired\",\"Expired\":true}\n");
    fmt(path, sizeof path, "%s/certs/node.ts.net.key", dir);
    CHECK(!unlink(path));
    status("node.ts.net", "{\"Error\":\"no certificate\",\"Missing\":true}\n");
    fmt(path, sizeof path, "%s/certs/node.ts.net.crt", dir);
    CHECK(!unlink(path));
    fmt(path, sizeof path, "%s/certs", dir);
    CHECK(!rmdir(path) && !rmdir(dir));
    return 0;
}
