/* Advance a bounded ACME renewal check, account, authorization, challenge and certificate order. */
#include "acme/acme_order.h"
#include "acme/acme_crypto.h"
#include "acme/acme_payload.h"
#include "acme/acme_reply.h"
#include "base/fmt.h"
#include "base/lifecycle.h"
#include "base/random.h"
#include "proto/http1.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include <openssl/evp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* A signed request's phase may first fetch a nonce, or fail. */
#define ACME_SIGNED (TO(ACME_PHASE_NONCE) | TO(ACME_PHASE_FAILED))
/* The order's diagram, one row per phase: the phases each may step to. order_enter is the
 * only writer of an order's phase, and checks each step against it. Rows are 32 bits wide, as
 * the order has more than 16 phases. */
static const uint32_t order_successors[] = {
    /* The renewal check, or the account; LOOKUP directly when a nonce is left over. */
    [ACME_PHASE_DIRECTORY] =
        TO(ACME_PHASE_ARI) | TO(ACME_PHASE_CHECK) | TO(ACME_PHASE_LOOKUP) | ACME_SIGNED,
    [ACME_PHASE_ARI] = TO(ACME_PHASE_CHECK),
    [ACME_PHASE_CHECK] = TO(ACME_PHASE_LOOKUP) | TO(ACME_PHASE_FAILED), /* acme_order_resume */
    /* Back to the signed phase that needed the nonce. */
    [ACME_PHASE_NONCE] = TO(ACME_PHASE_LOOKUP) | TO(ACME_PHASE_REGISTER) | TO(ACME_PHASE_ORDER) |
        TO(ACME_PHASE_AUTHZ) | TO(ACME_PHASE_ACCEPT) | TO(ACME_PHASE_POLL_AUTHZ) |
        TO(ACME_PHASE_POLL_ORDER) | TO(ACME_PHASE_FINALIZE) | TO(ACME_PHASE_POLL_CERT) |
        TO(ACME_PHASE_DOWNLOAD) | TO(ACME_PHASE_FAILED),
    [ACME_PHASE_LOOKUP] = TO(ACME_PHASE_REGISTER) | TO(ACME_PHASE_ORDER) | ACME_SIGNED,
    [ACME_PHASE_REGISTER] = TO(ACME_PHASE_ORDER) | ACME_SIGNED,
    [ACME_PHASE_ORDER] = TO(ACME_PHASE_AUTHZ) | ACME_SIGNED,
    /* A pending authorization's challenge, or the next authorization, or the order. */
    [ACME_PHASE_AUTHZ] = TO(ACME_PHASE_DNS) | TO(ACME_PHASE_ALPN) | TO(ACME_PHASE_AUTHZ) |
        TO(ACME_PHASE_POLL_ORDER) | ACME_SIGNED,
    [ACME_PHASE_DNS] = TO(ACME_PHASE_ACCEPT) | TO(ACME_PHASE_FAILED),
    [ACME_PHASE_ALPN] = TO(ACME_PHASE_ACCEPT) | TO(ACME_PHASE_FAILED),
    [ACME_PHASE_ACCEPT] = TO(ACME_PHASE_POLL_AUTHZ) | ACME_SIGNED,
    [ACME_PHASE_POLL_AUTHZ] = TO(ACME_PHASE_AUTHZ) | TO(ACME_PHASE_POLL_ORDER) | ACME_SIGNED,
    /* The order's status: valid downloads, ready finalizes, pending polls. */
    [ACME_PHASE_POLL_ORDER] = TO(ACME_PHASE_DOWNLOAD) | TO(ACME_PHASE_FINALIZE) | ACME_SIGNED,
    [ACME_PHASE_FINALIZE] =
        TO(ACME_PHASE_DOWNLOAD) | TO(ACME_PHASE_FINALIZE) | TO(ACME_PHASE_POLL_CERT) | ACME_SIGNED,
    [ACME_PHASE_POLL_CERT] = TO(ACME_PHASE_DOWNLOAD) | TO(ACME_PHASE_FINALIZE) | ACME_SIGNED,
    [ACME_PHASE_DOWNLOAD] = TO(ACME_PHASE_COMPLETE) | ACME_SIGNED,
    [ACME_PHASE_COMPLETE] = TO(ACME_PHASE_FAILED),
    [ACME_PHASE_FAILED] = TO(ACME_PHASE_ORDER), /* acme_order_dns_fallback */
};
#undef ACME_SIGNED
/* Move o to next; aborts on a step order_successors does not allow. */
static void order_enter(struct acme_order *o, enum acme_phase next)
{
    lifecycle_check(order_successors, o->phase, next);
    o->phase = next;
}
/* Stop the order with reason as its error, which it returns. */
static const char *fail_order(struct acme_order *o, const char *reason)
{
    order_enter(o, ACME_PHASE_FAILED);
    fmt_copy(o->error, sizeof o->error, reason);
    return o->error;
}
/* Stop the order on a CA reply it cannot use. */
static const char *invalid_response(struct acme_order *o)
{
    return fail_order(o, "invalid ACME response");
}
/* Go's ACME client: a pending authorization or order with no Retry-After polls after
 * ACME_POLL_MS; retries follow defaultBackoff. */
enum {
    ACME_POLL_MS = 1000,
    ACME_BACKOFF_FIRST_MS = 1000, /* doubling per retry */
    ACME_BACKOFF_DOUBLINGS = 30,  /* Go caps the shift here; ACME_BACKOFF_MAX_MS binds first */
    ACME_BACKOFF_MAX_MS = 10000,
    ACME_JITTER_MS = 1000 /* 1 to this many, added to each retry */
};
#define ACME_PRODUCTION_DIRECTORY "https://acme-v02.api.letsencrypt.org/directory"
const char *acme_directory(void)
{
    const char *directory = getenv("TS_DEBUG_ACME_DIRECTORY_URL");
    return directory && *directory ? directory : ACME_PRODUCTION_DIRECTORY;
}
int acme_directory_is_production(void)
{
    return !strcmp(acme_directory(), ACME_PRODUCTION_DIRECTORY);
}
int acme_order_init(struct acme_order *o, const struct acme_order_start *start)
{
    memset(o, 0, sizeof *o);
    if (strlen(start->directory) >= sizeof o->directory ||
        strlen(start->domain) >= sizeof o->domain)
        return -1;
    memcpy(o->directory, start->directory, strlen(start->directory) + 1);
    memcpy(o->domain, start->domain, strlen(start->domain) + 1);
    o->account = start->account;
    o->key = start->key;
    if (start->previous)
        o->previous = *start->previous;
    o->check = start->check_only;
    o->alpn = start->alpn;
    return 0;
}
void acme_order_release_keys(struct acme_order *o)
{
    EVP_PKEY_free(o->account);
    EVP_PKEY_free(o->key);
    o->account = o->key = NULL;
}
/* The phases answered locally rather than by the CA. */
static int local_phase(enum acme_phase phase)
{
    return phase == ACME_PHASE_DNS || phase == ACME_PHASE_ALPN || phase == ACME_PHASE_ARI;
}
/* Whether phase's request is signed with the account key, and so needs a nonce. */
static int signed_phase(enum acme_phase phase)
{
    const uint32_t signed_phases = TO(ACME_PHASE_LOOKUP) | TO(ACME_PHASE_REGISTER) |
        TO(ACME_PHASE_ORDER) | TO(ACME_PHASE_AUTHZ) | TO(ACME_PHASE_ACCEPT) |
        TO(ACME_PHASE_POLL_AUTHZ) | TO(ACME_PHASE_POLL_ORDER) | TO(ACME_PHASE_FINALIZE) |
        TO(ACME_PHASE_POLL_CERT) | TO(ACME_PHASE_DOWNLOAD);
    return (signed_phases >> phase & 1u) != 0;
}
/* Fill a for a phase whose request is not signed: the CA's directory, nonce and renewal-info
 * requests, and the caller's DNS, ALPN and CHECK steps. */
static void unsigned_action(struct acme_order *o, struct acme_action *a)
{
    switch (o->phase) {
    case ACME_PHASE_DIRECTORY:
        a->url = o->directory;
        a->method = "GET";
        return;
    case ACME_PHASE_NONCE:
        a->url = o->new_nonce;
        a->method = "HEAD";
        return;
    case ACME_PHASE_ARI: {
        size_t n = strlen(o->renewal_info);
        fmt(o->payload, sizeof o->payload, "%s%s%s", o->renewal_info,
            n && o->renewal_info[n - 1] == '/' ? "" : "/", o->previous.id);
        a->url = o->payload;
        a->method = "GET";
        return;
    }
    case ACME_PHASE_DNS:
        *a = (struct acme_action){.kind = ACME_DNS, .record = o->dns_name, .value = o->dns_value};
        return;
    case ACME_PHASE_ALPN:
    case ACME_PHASE_CHECK:
        *a = (struct acme_action){.kind = o->phase == ACME_PHASE_ALPN ? ACME_ALPN : ACME_CHECK,
                                  .domain = o->domain};
        return;
    default: /* the caller's bug: a COMPLETE order takes no action */
        abort();
    }
}
/* Replace a's body with its JWS for a->url, signed with the account key under the
 * account's kid, or with the key itself for the account lookup and registration. */
static const char *sign_request(struct acme_order *o, struct acme_action *a)
{
    const struct acme_sign s = {
        o->account, o->nonce, a->url,
        o->phase == ACME_PHASE_LOOKUP || o->phase == ACME_PHASE_REGISTER ? NULL : o->kid,
        a->body ? a->body : ""};
    a->len = acme_jws(&s, o->jws);
    a->body = o->jws;
    return a->len ? NULL : fail_order(o, "signing ACME request");
}
/* Fill a for a signed phase's request and sign it. */
static const char *signed_action(struct acme_order *o, struct acme_action *a)
{
    switch (o->phase) {
    case ACME_PHASE_LOOKUP:
        a->url = o->new_account;
        a->body = "{\"onlyReturnExisting\":true}";
        break;
    case ACME_PHASE_REGISTER:
        a->url = o->new_account;
        a->body = "{\"termsOfServiceAgreed\":true}";
        break;
    case ACME_PHASE_ORDER:
        a->url = o->new_order;
        acme_payload_new_order(o->payload, sizeof o->payload, o->domain, o->previous.id);
        a->body = o->payload;
        break;
    case ACME_PHASE_AUTHZ:
    case ACME_PHASE_POLL_AUTHZ:
        a->url = o->authz[o->auth_index];
        break;
    case ACME_PHASE_ACCEPT:
        a->url = o->challenge;
        a->body = "{}";
        break;
    case ACME_PHASE_POLL_ORDER:
    case ACME_PHASE_POLL_CERT:
        a->url = o->order;
        break;
    case ACME_PHASE_FINALIZE:
        a->url = o->finalize;
        if (acme_payload_finalize(o->payload, sizeof o->payload, o->key, o->domain))
            return fail_order(o, "creating certificate request");
        a->body = o->payload;
        break;
    case ACME_PHASE_DOWNLOAD:
        a->url = o->cert;
        break;
    default: /* signed_phase admits only the phases above */
        abort();
    }
    return sign_request(o, a);
}
const char *acme_order_take_action(struct acme_order *o, struct acme_action *a)
{
    *a = (struct acme_action){.kind = ACME_HTTP, .method = "POST", .delay_ms = o->delay_ms};
    o->delay_ms = 0;
    if (o->phase == ACME_PHASE_FAILED)
        return o->error;
    if (signed_phase(o->phase)) {
        if (*o->nonce)
            return signed_action(o, a);
        o->resume = o->phase; /* fetch a nonce first, then return to this phase */
        order_enter(o, ACME_PHASE_NONCE);
    }
    unsigned_action(o, a);
    return NULL;
}
static int parse_order(struct acme_order *o, const struct acme_response *r)
{
    size_t n, at = 0, len;
    const char *arr = json_value_member(r->body, r->len, "authorizations", &n), *v;
    if (!arr || acme_reply_string(r->body, r->len, "finalize", o->finalize, sizeof o->finalize))
        return -1;
    while ((v = json_value_item(arr, n, &at, &len))) {
        if (o->auth_count == ACME_AUTHZ_MAX ||
            json_value_string(v, len, o->authz[o->auth_count], ACME_URL_MAX) ||
            !*o->authz[o->auth_count])
            return -1;
        o->auth_count++;
    }
    if (!o->auth_count || !r->location || !*r->location ||
        fmt_copy(o->order, sizeof o->order, r->location) >= sizeof o->order)
        return -1;
    order_enter(o, ACME_PHASE_AUTHZ);
    return 0;
}
static void next_auth(struct acme_order *o)
{
    order_enter(o, ++o->auth_index == o->auth_count ? ACME_PHASE_POLL_ORDER : ACME_PHASE_AUTHZ);
}
static int parse_auth(struct acme_order *o, const struct acme_response *r)
{
    char status[32], domain[ACME_DOMAIN_MAX];
    size_t n;
    if (acme_reply_string(r->body, r->len, "status", status, sizeof status))
        return -1;
    if (!strcmp(status, "valid")) {
        next_auth(o);
        return 0;
    }
    if (strcmp(status, "pending") != 0 && strcmp(status, "processing") != 0)
        return -1;
    if (o->phase == ACME_PHASE_POLL_AUTHZ) {
        o->delay_ms = r->retry_ms ? r->retry_ms : ACME_POLL_MS;
        return 0;
    }
    const char *id = json_value_member(r->body, r->len, "identifier", &n);
    if (!id || acme_reply_string(id, n, "value", domain, sizeof domain))
        return -1;
    const char *base = acme_base_domain(o->domain);
    if (strcmp(domain, base) != 0 && strcmp(domain, o->domain) != 0)
        return -1;
    fmt(o->dns_name, sizeof o->dns_name, "_acme-challenge.%s", base);
    const char *arr = json_value_member(r->body, r->len, "challenges", &n), *v;
    size_t at = 0, len;
    const char *want = o->alpn ? "tls-alpn-01" : "dns-01";
    while (arr && (v = json_value_item(arr, n, &at, &len))) {
        char type[32], token[256];
        if (acme_reply_string(v, len, "type", type, sizeof type) || strcmp(type, want) != 0)
            continue;
        if (acme_reply_string(v, len, "url", o->challenge, sizeof o->challenge) ||
            acme_reply_string(v, len, "token", token, sizeof token) ||
            (o->alpn ? acme_key_authorization(o->account, token, o->alpn_digest)
                     : acme_dns_record(o->account, token, o->dns_value)))
            return -1;
        order_enter(o, o->alpn ? ACME_PHASE_ALPN : ACME_PHASE_DNS);
        return 0;
    }
    fail_order(o, o->alpn ? "tls-alpn-01 challenge not offered" : "dns-01 challenge not offered");
    return -1;
}
static int parse_directory(struct acme_order *o, const struct acme_response *r)
{
    if (acme_reply_string(r->body, r->len, "newNonce", o->new_nonce, sizeof o->new_nonce) ||
        acme_reply_string(r->body, r->len, "newAccount", o->new_account, sizeof o->new_account) ||
        acme_reply_string(r->body, r->len, "newOrder", o->new_order, sizeof o->new_order))
        return -1;
    acme_reply_string(r->body, r->len, "renewalInfo", o->renewal_info, sizeof o->renewal_info);
    o->resume = ACME_PHASE_LOOKUP;
    if (o->check)
        order_enter(o, *o->renewal_info && *o->previous.id ? ACME_PHASE_ARI : ACME_PHASE_CHECK);
    else
        order_enter(o, *o->nonce ? ACME_PHASE_LOOKUP : ACME_PHASE_NONCE);
    return 0;
}
static int parse_account(struct acme_order *o, const struct acme_response *r)
{
    char status[32];
    if (acme_reply_string(r->body, r->len, "status", status, sizeof status) ||
        strcmp(status, "valid") != 0 || !r->location || !*r->location ||
        fmt_copy(o->kid, sizeof o->kid, r->location) >= sizeof o->kid)
        return -1;
    order_enter(o, ACME_PHASE_ORDER);
    return 0;
}
/* The order's status, polled or after finalize: valid downloads, ready finalizes, and
 * pending or processing polls again. */
static int parse_status(struct acme_order *o, const struct acme_response *r)
{
    char status[32];
    if (acme_reply_string(r->body, r->len, "status", status, sizeof status))
        return -1;
    if (!strcmp(status, "valid")) {
        if (acme_reply_string(r->body, r->len, "certificate", o->cert, sizeof o->cert))
            return -1;
        order_enter(o, ACME_PHASE_DOWNLOAD);
    } else if (!strcmp(status, "ready"))
        order_enter(o, ACME_PHASE_FINALIZE);
    else if (!strcmp(status, "pending") || !strcmp(status, "processing")) {
        if (o->phase == ACME_PHASE_FINALIZE)
            order_enter(o, ACME_PHASE_POLL_CERT);
        o->delay_ms = r->retry_ms ? r->retry_ms : ACME_POLL_MS;
    } else
        return -1;
    return 0;
}
static int advance_success(struct acme_order *o, const struct acme_response *r)
{
    switch (o->phase) {
    case ACME_PHASE_DIRECTORY:
        return parse_directory(o, r);
    case ACME_PHASE_NONCE:
        order_enter(o, o->resume);
        return *o->nonce ? 0 : -1;
    case ACME_PHASE_LOOKUP:
    case ACME_PHASE_REGISTER:
        return parse_account(o, r);
    case ACME_PHASE_ORDER:
        return parse_order(o, r);
    case ACME_PHASE_AUTHZ:
    case ACME_PHASE_POLL_AUTHZ:
        return parse_auth(o, r);
    case ACME_PHASE_DNS:
    case ACME_PHASE_ALPN:
        order_enter(o, ACME_PHASE_ACCEPT);
        return 0;
    case ACME_PHASE_ACCEPT:
        order_enter(o, ACME_PHASE_POLL_AUTHZ);
        return 0;
    case ACME_PHASE_POLL_ORDER:
    case ACME_PHASE_FINALIZE:
    case ACME_PHASE_POLL_CERT:
        return parse_status(o, r);
    case ACME_PHASE_DOWNLOAD:
        order_enter(o, ACME_PHASE_COMPLETE);
        return 0;
    default: /* no response is due in CHECK or COMPLETE */
        return -1;
    }
}
/* Any ACME_PHASE_ARI failure falls back to the expiry rule, as the reference does. */
static void parse_window(struct acme_order *o, const struct acme_response *r)
{
    size_t n;
    const char *window = r->status == 200 && json_valid(r->body, r->len)
        ? json_value_member(r->body, r->len, "suggestedWindow", &n)
        : NULL;
    o->ari = window && !acme_reply_time(window, n, "start", &o->window[0]) &&
        !acme_reply_time(window, n, "end", &o->window[1]);
    order_enter(o, ACME_PHASE_CHECK);
}
/* Whether a CA reply in phase must be JSON: all but the nonce fetch and the certificate. */
static int json_reply(enum acme_phase phase)
{
    return !local_phase(phase) && phase != ACME_PHASE_NONCE && phase != ACME_PHASE_DOWNLOAD;
}
/* Go's ACME client retries 5xx, 429 and badNonce with defaultBackoff: Retry-After, else the
 * doubling backoff up to its cap, plus jitter, until its caller gives up. */
static int retry(struct acme_order *o, const struct acme_response *r)
{
    char type[128];
    if (r->status < 500 && r->status != 429 &&
        (r->status < 400 || !json_valid(r->body, r->len) ||
         acme_reply_string(r->body, r->len, "type", type, sizeof type) ||
         strcmp(type, "urn:ietf:params:acme:error:badNonce") != 0))
        return 0;
    uint16_t jitter;
    random_bytes(&jitter, sizeof jitter);
    uint64_t extra = 1 + jitter % ACME_JITTER_MS;
    uint64_t n = ++o->retries > ACME_BACKOFF_DOUBLINGS ? ACME_BACKOFF_DOUBLINGS : o->retries;
    uint64_t backoff = ((uint64_t)ACME_BACKOFF_FIRST_MS << (n - 1)) + extra;
    if (r->retry_ms)
        o->delay_ms = r->retry_ms + extra;
    else
        o->delay_ms = backoff < ACME_BACKOFF_MAX_MS ? backoff : ACME_BACKOFF_MAX_MS;
    return 1;
}
const char *acme_order_advance(struct acme_order *o, const struct acme_response *r)
{
    if (o->phase == ACME_PHASE_FAILED)
        return o->error;
    if (o->phase == ACME_PHASE_ARI) {
        parse_window(o, r);
        return NULL;
    }
    if (!r->status)
        return fail_order(o, "ACME transport failed");
    int redirect = r->status >= 300 && r->status < 400;
    if (!redirect && !local_phase(o->phase)) {
        if (r->nonce && strlen(r->nonce) >= sizeof o->nonce)
            return fail_order(o, "ACME nonce exceeds limit");
        fmt_copy(o->nonce, sizeof o->nonce, r->nonce ? r->nonce : "");
        if (retry(o, r))
            return NULL;
    }
    if (!redirect && json_reply(o->phase) && !json_valid(r->body, r->len))
        return invalid_response(o);
    if (r->status >= 300) {
        char type[128], detail[sizeof o->error];
        acme_reply_text(r->body, r->len, "type", type, sizeof type);
        if (!redirect && o->phase == ACME_PHASE_LOOKUP &&
            !strcmp(type, "urn:ietf:params:acme:error:accountDoesNotExist")) {
            order_enter(o, ACME_PHASE_REGISTER);
            return NULL;
        }
        if (redirect && !r->len)
            fmt(detail, sizeof detail, "%u %s", r->status, http1_reason(r->status));
        else if (redirect && !json_valid(r->body, r->len))
            fmt(detail, sizeof detail, "%.*s", (int)r->len, r->body);
        else
            acme_reply_text(r->body, r->len, "detail", detail, sizeof detail);
        order_enter(o, ACME_PHASE_FAILED);
        fmt(o->error, sizeof o->error, "%u %s: %s", r->status, type, detail);
        return o->error;
    }
    o->retries = 0;
    if (!advance_success(o, r))
        return NULL;
    return o->phase == ACME_PHASE_FAILED ? o->error : invalid_response(o);
}
void acme_order_resume(struct acme_order *o)
{
    if (o->phase != ACME_PHASE_CHECK)
        abort(); /* the caller's bug: only a finished renewal check resumes */
    o->check = 0;
    order_enter(o, ACME_PHASE_LOOKUP);
}
void acme_order_drop_replaces(struct acme_order *o)
{
    o->previous.id[0] = 0;
}
int acme_order_dns_fallback(struct acme_order *o)
{
    if (!o->alpn || !*o->kid)
        return -1;
    o->alpn = 0;
    o->auth_count = o->auth_index = o->retries = 0;
    if (o->phase != ACME_PHASE_FAILED)
        order_enter(o, ACME_PHASE_FAILED); /* stop it first: only a stopped order restarts */
    order_enter(o, ACME_PHASE_ORDER);
    return 0;
}
