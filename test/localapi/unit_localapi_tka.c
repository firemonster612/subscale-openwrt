/* tka/disable's body is the raw disablement secret, and start's AuthKey may be a wrapped key
 * holding a private key: once the request ends, whether it succeeded or failed, no buffer in
 * .bss holds them. The backend's change and start are answered by the test (--wrap:
 * WRAP_unit_localapi_tka in mk/unit.mk). */
#define _GNU_SOURCE
#include "../ipn/tka_authority_fixture.h"
#include "../support/bss.h"
#include "../support/scratch.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "ipn/ipn.h"
#include "ipn/ipn_tka.h"
#include "localapi/localapi.h"
#include "localapi_client.h"
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static const char secret[] = "a disablement secret of 32 bytes";
/* A wrapped key's private key, as its base64 text. */
static const char wrapped_priv[] =
    "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2"
    "d3h5ejAxMjM0NTY3ODkrLw";
static const char *start_want;
static int started;
static enum ipn_tka_result outcome;

void __wrap_ipn_tka_change(enum ipn_tka_change_op op, const char *body, size_t n,
                           ipn_tka_change_done *done, void *ctx)
{
    CHECK(op == IPN_TKA_DISABLE && n == 32 && !memcmp(body, secret, 32));
    done(ctx, outcome, "", 0);
}
WRAP_STUB(ipn_tka_change);

const char *__wrap_ipn_start(const struct ipn_prefs *update, const char *authkey)
{
    (void)update;
    started += !strcmp(authkey, start_want);
    return NULL;
}
WRAP_STUB(ipn_start);

/* Posts body to route on a fresh connection, which stays open; the reply's status line must
 * start with want, and neither secret may be left in .bss. */
static void post(const char *path, const char *route, const char *body, const char *want)
{
    int fd = localapi_test_dial(path, 0);
    char req[512];
    fmt(req, sizeof req, "POST /localapi/v0/%s HTTP/1.1\r\nContent-Length: %zu\r\n\r\n%s", route,
        strlen(body), body);
    char reply[256];
    localapi_test_until(fd, req, "\r\n", reply, sizeof reply);
    CHECK(!memcmp(reply, want, strlen(want)));
    CHECK(!in_bss(secret, 32) && !in_bss(wrapped_priv, 40));
    close(fd);
}

/* start passes the key on and keeps no copy, and keeps none when the body does not decode. */
static void start_forgets_key(const char *path)
{
    char body[256], want[160];
    fmt(want, sizeof want, "tskey-auth-k1--TLAAAA-%s", wrapped_priv);
    fmt(body, sizeof body, "{\"AuthKey\":\"%s\"}", want);
    start_want = want;
    post(path, "start", body, "HTTP/1.1 204 ");
    CHECK(started == 1);
    fmt(body, sizeof body, "{\"AuthKey\":\"%s\",}", want);
    post(path, "start", body, "HTTP/1.1 400 ");
}

static struct tka_authority authority;

int __wrap_ipn_tka_active(void)
{
    return 1;
}
WRAP_STUB(ipn_tka_active);

struct tka_authority *__wrap_ipn_tka_authority(void)
{
    return &authority;
}
WRAP_STUB(ipn_tka_authority);

unsigned __wrap_tka_store_chain_count(const struct tka_store *store, const struct tka_hash *head,
                                      unsigned limit)
{
    (void)store;
    return head->b[0] < limit ? head->b[0] : limit;
}
WRAP_STUB(tka_store_chain_count);

int __wrap_tka_store_get(struct tka_store *store, const struct tka_hash *hash, struct tka_aum *a)
{
    (void)store;
    CHECK(hash->b[0] >= 1 && hash->b[0] <= 49);
    a->len = sizeof a->raw;
    memset(a->raw, hash->b[0], a->len);
    a->raw[0] = (uint8_t)(hash->b[0] - 1);
    a->prev.len = hash->b[0] > 1;
    return 0;
}
WRAP_STUB(tka_store_get);

static void log_keeps_starting_head(const char *path)
{
    static char response[600 * 1024];
    authority.head.b[0] = 48;
    int fd = localapi_test_dial(path, 0);
    size_t n = localapi_test_until(fd, "GET /localapi/v0/tka/log HTTP/1.0\r\n\r\n", "\r\n\r\n",
                                   response, 4096);
    authority.head.b[0] = 49;
    n += loop_drive_recv(fd, response + n, sizeof response - n - 1);
    response[n] = 0;
    CHECK(n > 512 * 1024 && response[n - 1] == ']');
    CHECK(strstr(response, "\"Hash\": [\n\t\t\t48,"));
    CHECK(!strstr(response, "\"Hash\": [\n\t\t\t49,"));
    CHECK(!close(fd));
}

int main(void)
{
    char dir[64], path[108];
    scratch_dir(dir, sizeof dir, "localapi-tka");
    fmt(path, sizeof path, "%s/api", dir);
    CHECK(!loop_init() && !localapi_listen(path));
    outcome = IPN_TKA_CHANGE_DONE;
    post(path, "tka/disable", secret, "HTTP/1.1 200 ");
    outcome = IPN_TKA_CHANGE_REJECTED;
    post(path, "tka/disable", secret, "HTTP/1.1 400 ");
    start_forgets_key(path);
    log_keeps_starting_head(path);
    localapi_close();
    scratch_remove(dir);
    return 0;
}
