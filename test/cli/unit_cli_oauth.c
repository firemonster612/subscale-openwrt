/* OAuth minting clears temporary secrets and responses after success and a transport error. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/wrap.h"
#include "base/lit.h"
#include "cli/cli_https.h"
#include "cli/cli_oauth.h"
#include "cli/cli_poll.h"
#include "crypto/crypto.h"
#include "prefs/ipn_prefs.h"
#include "tka/tka_authkey.h"
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *const credentials[] = {
    "tskey-client-wipe+secret",
    "tskey-client-wipe%2Bsecret",
    "c29tZS1jbGllbnQtaWQ6dHNrZXktY2xpZW50LXdpcGUlMkJzZWNyZXQ=",
    "access-wipe-fixture",
    "minted-wipe-fixture",
};
static const char *response_body;
static size_t response_len;
static unsigned wiped;
static int peer = -1, requests, fail_mint;

static void check_zero(const void *buf, size_t n)
{
    const unsigned char *p = buf;
    for (size_t i = 0; i < n; i++)
        CHECK(p[i] == 0);
}

void __real_crypto_wipe(void *buf, size_t n);
void __wrap_crypto_wipe(void *buf, size_t n)
{
    unsigned found = 0;
    for (size_t i = 0; i < sizeof credentials / sizeof credentials[0]; i++)
        if (memmem(buf, n, credentials[i], strlen(credentials[i])))
            found |= 1u << i;
    __real_crypto_wipe(buf, n);
    if (found)
        check_zero(buf, n);
    wiped |= found;
}
WRAP_STUB(crypto_wipe);

int __real_cli_remote_request(const struct cli_remote_request *q, struct cli_remote_response *r);
int __wrap_cli_remote_request(const struct cli_remote_request *q, struct cli_remote_response *r)
{
    int failed = __real_cli_remote_request(q, r);
    if (!failed && r->len >= response_len) {
        response_body = r->body;
        response_len = r->len;
    }
    return failed;
}
WRAP_STUB(cli_remote_request);

int __wrap_cli_tcp_connect(const struct netaddr *addr, int timeout_ms, int *fd)
{
    (void)addr;
    (void)timeout_ms;
    if (peer >= 0)
        close(peer);
    int sockets[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, sockets));
    *fd = sockets[0];
    peer = sockets[1];
    const char *body;
    switch (requests++) {
    case 0:
        body = "{\"error\":\"use form authentication\"}";
        break;
    case 1:
        body = "{\"access_token\":\"access-wipe-fixture\"}";
        break;
    default:
        body = "{\"key\":\"minted-wipe-fixture\"}";
        break;
    }
    size_t len = strlen(body);
    char head[160];
    size_t n = fmt(head, sizeof head,
                   "HTTP/1.1 %s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n",
                   requests == 1 ? "401 Unauthorized" : "200 OK",
                   fail_mint && requests == 3 ? len + 1 : len);
    CHECK(!write_all(peer, head, n) && !write_all(peer, body, len));
    CHECK(!shutdown(peer, SHUT_WR));
    return 0;
}
WRAP_STUB(cli_tcp_connect);

static void mint(int fail)
{
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_INPUT);
    CHECK(!ipn_prefs_parse(&p, NULL, LIT("{\"AdvertiseTags\":[\"tag:wipe\"]}")));
    char input[160], key[TKA_AUTHKEY_MAX + 1] = "";
    fmt(input, sizeof input, "%s?baseURL=http%%3A%%2F%%2F127.0.0.1", credentials[0]);
    requests = 0;
    fail_mint = fail;
    response_len = 0;
    wiped = 0;
    CHECK_INT(cli_oauth_key(&p, input, key), fail);
    CHECK_INT(requests, 3);
    CHECK_STR(key, fail ? "" : credentials[4]);
    CHECK(response_len && response_body);
    check_zero(response_body, response_len);
    CHECK(wiped == (1u << (sizeof credentials / sizeof credentials[0])) - 1);
    close(peer);
    peer = -1;
}

int main(void)
{
    mint(0);
    mint(1);
    return 0;
}
