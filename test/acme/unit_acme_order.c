/* Replay DNS-01 issuance with seeded nonce/poll sequences through the sans-I/O API. */
#include "../support/check.h"
#include "acme/acme.h"
#include "acme/acme_http.h"
#include "acme/acme_order.h"
#include "base/fmt.h"
#include <openssl/evp.h>
#include <signal.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static struct acme_order order;
static unsigned seed = 6;
static const char *directory = "{\"newNonce\":\"http://ca/nonce\",\"newAccount\":\"http://ca/"
                               "account\",\"newOrder\":\"http://ca/new-order\"}";
static const char *authorization =
    "{\"status\":\"pending\",\"identifier\":{\"type\":\"dns\",\"value\":\"node.ts.net\"},"
    "\"challenges\":[{\"type\":\"dns-01\",\"url\":\"http://ca/"
    "challenge\",\"token\":\"test-token\"}]}";
static struct acme_action action;
static void advance(unsigned status, const char *body, const char *location)
{
    const struct acme_response r = {status, body, "nonce-next", location, strlen(body), 0};
    CHECK(!acme_order_advance(&order, &r));
    if (order.phase != ACME_PHASE_COMPLETE)
        CHECK(!acme_order_take_action(&order, &action));
}
static void expect(const char *url)
{
    CHECK(action.kind == ACME_HTTP && !strcmp(action.url, url));
    if (!strcmp(action.method, "POST")) {
        seed = seed * 1664525u + 1013904223u;
        if (seed & 0x100) {
            advance(400, "{\"type\":\"urn:ietf:params:acme:error:badNonce\"}", "");
            CHECK(!strcmp(action.url, url) && !strcmp(action.method, "POST"));
        }
    }
}
static const char *ari_directory =
    "{\"newNonce\":\"http://ca/nonce\",\"newAccount\":\"http://ca/account\",\"newOrder\":"
    "\"http://ca/new-order\",\"renewalInfo\":\"http://ca/renewal-info\"}";
static void begin_order(EVP_PKEY *account, EVP_PKEY *key, uint8_t check_only, uint8_t alpn)
{
    static const struct acme_previous previous = {.id = "aki.serial"};
    const struct acme_order_start start = {
        "http://ca/directory", "node.ts.net", account, key, &previous, check_only, alpn};
    CHECK(!acme_order_init(&order, &start));
    CHECK(!acme_order_take_action(&order, &action));
    advance(200, ari_directory, "");
}
/* ARI window, fallback on a failed lookup, then "replaces" in the renewal's newOrder. */
static void renewal(EVP_PKEY *account, EVP_PKEY *key)
{
    begin_order(account, key, 1, 0);
    CHECK(!strcmp(action.method, "GET") &&
          !strcmp(action.url, "http://ca/renewal-info/aki.serial"));
    advance(200,
            "{\"suggestedWindow\":{\"start\":\"2025-01-02T03:04:05Z\",\"end\":"
            "\"2025-01-02T04:04:05.5+01:00\"}}",
            "");
    CHECK(action.kind == ACME_CHECK && order.ari && order.window[0] == 1735787045 &&
          order.window[1] == 1735787045);
    begin_order(account, key, 1, 0);
    advance(404, "not found", "");
    CHECK(action.kind == ACME_CHECK && !order.ari);
    acme_order_resume(&order);
    CHECK(!acme_order_take_action(&order, &action));
    expect("http://ca/account");
    advance(200, "{\"status\":\"valid\"}", "http://ca/account/1");
    expect("http://ca/new-order");
    CHECK(strstr(order.payload, "],\"replaces\":\"aki.serial\"}"));
    for (unsigned i = 0; i < 6; i++) {
        advance(503, "unavailable", "");
        uint64_t base = UINT64_C(1000) << (order.retries - 1); /* expect() may add a badNonce */
        CHECK_STR(action.url, "http://ca/new-order");
        CHECK(base < 10000 ? action.delay_ms > base && action.delay_ms <= base + 1000
                           : action.delay_ms == 10000);
    }
    const struct acme_response limited = {429, "{}", "n", "", 2, 5000};
    CHECK(!acme_order_advance(&order, &limited) && !acme_order_take_action(&order, &action));
    CHECK(action.delay_ms > 5000 && action.delay_ms <= 6000);
}
/* A CA error's detail of any length reaches the error text, cut only where that text ends. */
static void error_detail(const struct acme_order_start *start, size_t length)
{
    char detail[1024], body[1100], want[sizeof order.error];
    memset(detail, 'd', length);
    detail[length] = 0;
    fmt(body, sizeof body,
        "{\"type\":\"urn:ietf:params:acme:error:unauthorized\",\"detail\":\"%s\"}", detail);
    CHECK(!acme_order_init(&order, start));
    CHECK(!acme_order_take_action(&order, &action));
    advance(200, directory, "");
    const struct acme_response r = {403, body, "nonce-next", "", strlen(body), 0};
    const char *error = acme_order_advance(&order, &r);
    fmt(want, sizeof want, "403 urn:ietf:params:acme:error:unauthorized: %s", detail);
    CHECK(error && !strcmp(error, want));
}
/* Only a finished renewal check resumes; anywhere else acme_order_resume stops the daemon. */
static void resume_outside_check(EVP_PKEY *account, EVP_PKEY *key)
{
    begin_order(account, key, 0, 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        /* The abort is expected: leave no core file behind. */
        (void)setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0});
        acme_order_resume(&order);
        _exit(0);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
}
static const char *created =
    "{\"status\":\"pending\",\"authorizations\":[\"http://ca/authz\"],\"finalize\":"
    "\"http://ca/finalize\"}";
static const char *alpn_authorization =
    "{\"status\":\"pending\",\"identifier\":{\"type\":\"dns\",\"value\":\"node.ts.net\"},"
    "\"challenges\":[{\"type\":\"dns-01\",\"url\":\"http://ca/dns\",\"token\":\"t\"},"
    "{\"type\":\"tls-alpn-01\",\"url\":\"http://ca/alpn\",\"token\":\"t\"}]}";
/* A tls-alpn-01 order with its account, at the step that publishes the challenge certificate. */
static void alpn_challenge(EVP_PKEY *account, EVP_PKEY *key)
{
    begin_order(account, key, 0, 1);
    advance(200, "{\"status\":\"valid\"}", "http://ca/account/1");
    advance(201, created, "http://ca/order");
    advance(200, alpn_authorization, "");
    CHECK(action.kind == ACME_ALPN && !strcmp(action.domain, "node.ts.net"));
}
/* tls-alpn-01 publishes the key authorization digest, then falls back to dns-01 on failure. */
static void alpn(EVP_PKEY *account, EVP_PKEY *key)
{
    alpn_challenge(account, key);
    uint8_t digest[32];
    CHECK(!acme_key_authorization(account, "t", digest) &&
          !memcmp(digest, order.alpn_digest, sizeof digest));
    advance(200, "{}", "");
    CHECK_STR(action.url, "http://ca/alpn");
    const char *denied = "{\"type\":\"unauthorized\"}";
    const struct acme_response r = {403, denied, "n", "", strlen(denied), 0};
    CHECK(acme_order_advance(&order, &r));
    CHECK(!acme_order_dns_fallback(&order) && acme_order_dns_fallback(&order));
    CHECK(!acme_order_take_action(&order, &action) && !strcmp(action.url, "http://ca/new-order"));
}
static void restarts_as_dns(void)
{
    CHECK(!acme_order_dns_fallback(&order));
    CHECK(!acme_order_take_action(&order, &action));
    CHECK_STR(action.url, "http://ca/new-order");
}
/* acme.c's finish() falls back to dns-01 after any error, including ones that leave the
 * order mid-flow: a request that cannot start, a challenge certificate that cannot be
 * published, a downloaded chain that cannot be stored. */
static void fallback_mid_flow(EVP_PKEY *account, EVP_PKEY *key)
{
    begin_order(account, key, 0, 1);
    advance(200, "{\"status\":\"valid\"}", "http://ca/account/1");
    restarts_as_dns();
    alpn_challenge(account, key);
    restarts_as_dns();
    alpn_challenge(account, key);
    advance(200, "{}", "");
    advance(200, "{\"status\":\"pending\"}", "");
    advance(200, "{\"status\":\"valid\"}", "");
    advance(200, "{\"status\":\"valid\",\"certificate\":\"http://ca/cert\"}", "");
    advance(200, "PEM delivered to the caller", "");
    CHECK(order.phase == ACME_PHASE_COMPLETE);
    restarts_as_dns();
}
static void reject_nonce_redirect(const struct acme_order_start *start)
{
    CHECK(!acme_order_init(&order, start));
    const struct acme_response dir = {.status = 200, .body = directory, .len = strlen(directory)};
    CHECK(!acme_order_advance(&order, &dir));
    CHECK(!acme_order_take_action(&order, &action));
    CHECK(action.kind == ACME_HTTP && !strcmp(action.method, "HEAD") &&
          !strcmp(action.url, "http://ca/nonce"));
    const struct acme_response redirect = {
        .status = 302, .body = "", .nonce = "redirect-nonce", .location = "http://ca/next-nonce"};
    const char *error = acme_order_advance(&order, &redirect);
    CHECK(error && !strcmp(error, "302 : 302 Found"));
    const char *next = acme_order_take_action(&order, &action);
    CHECK(next && !strcmp(error, next));
}
int main(void)
{
    EVP_PKEY *account = acme_key_new(), *key = acme_key_new();
    CHECK(account && key);
    renewal(account, key);
    resume_outside_check(account, key);
    alpn(account, key);
    fallback_mid_flow(account, key);
    const struct acme_order_start start = {.directory = "http://ca/directory",
                                           .domain = "node.ts.net",
                                           .account = account,
                                           .key = key};
    reject_nonce_redirect(&start);
    error_detail(&start, 300);
    error_detail(&start, 600);
    for (unsigned run = 0; run < 32; run++) {
        CHECK(!acme_order_init(&order, &start));
        CHECK(!acme_order_take_action(&order, &action));
        expect("http://ca/directory");
        advance(200, directory, "");
        expect("http://ca/account");
        advance(400, "{\"type\":\"urn:ietf:params:acme:error:accountDoesNotExist\"}", "");
        expect("http://ca/account");
        advance(201, "{\"status\":\"valid\"}", "http://ca/account/1");
        expect("http://ca/new-order");
        advance(201,
                "{\"status\":\"pending\",\"authorizations\":[\"http://ca/"
                "authz\"],\"finalize\":\"http://ca/finalize\"}",
                "http://ca/order");
        expect("http://ca/authz");
        advance(200, authorization, "");
        CHECK(action.kind == ACME_DNS && !strcmp(action.record, "_acme-challenge.node.ts.net"));
        CHECK(strlen(action.value) == 43);
        advance(200, "{}", "");
        expect("http://ca/challenge");
        advance(200, "{\"status\":\"pending\"}", "");
        for (unsigned i = 0; i < run % 4; i++) {
            expect("http://ca/authz");
            advance(200, "{\"status\":\"pending\"}", "");
            CHECK(action.delay_ms == 1000);
        }
        advance(200, "{\"status\":\"valid\"}", "");
        expect("http://ca/order");
        advance(200, "{\"status\":\"ready\"}", "");
        expect("http://ca/finalize");
        advance(200, "{\"status\":\"processing\"}", "");
        expect("http://ca/order");
        advance(200, "{\"status\":\"valid\",\"certificate\":\"http://ca/cert\"}", "");
        expect("http://ca/cert");
        advance(200, "PEM delivered to the caller", "");
        CHECK(order.phase == ACME_PHASE_COMPLETE);
    }
    EVP_PKEY_free(account);
    EVP_PKEY_free(key);
    fd_printf(1, "size struct acme_order: %zu bytes\n", sizeof order);
    fd_printf(1, "size struct acme_action: %zu bytes\n", sizeof action);
    fd_printf(1, "size struct acme_response: %zu bytes\n", sizeof(struct acme_response));
    fd_printf(1, "size struct acme_pair: %zu bytes\n", sizeof(struct acme_pair));
    fd_printf(1, "size acme job: %zu bytes\n", acme_job_size());
    fd_printf(1, "size acme http: %zu bytes\n", acme_http_size());
    return 0;
}
