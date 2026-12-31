/* A LocalAPI tailnet lock change waits while the sync has a control RPC in flight and runs
 * once it ends, before the sync a netmap during that sync asks for; a second change is refused
 * at once; affected-sigs never blocks a write; a netmap arriving during a change's RPC syncs
 * once that RPC ends; a cancelled change never answers; local-disable drops the
 * authority and records its state ID, and fails without removing anything when the state
 * file cannot be written; init's support disablement secret, raw or as the base64 the
 * finish request carried, is wiped when init ends; wrap-preauth-key's lock key text is wiped
 * whether its body parses or not; a change whose RPC fails says why, over our reply bound or
 * as the reference words it.
 * Control's RPCs are answered here (--wrap: WRAP_unit_ipn_tka_change in
 * mk/unit.mk). */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/bss.h"
#include "../support/scratch.h"
#include "../tka/tka_fixture.h"
#include "base/base64.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "control/control.h"
#include "crypto/crypto.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_tka_internal.h"
#include "ipn_profile_fixture.h"
#include "ipn_tka_fake.h"
#include "netmap/netmap.h"
#include "tka/tka.h"
#include "tka/tka_authkey.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Our profile, in a state file at path: logged in, with fixture key 0 as its tailnet lock
 * key. */
static void profile(const char *path)
{
    uint8_t node[32], nl[64];
    memset(node, 9, 32);
    memcpy(nl, tka_fixture_seed[0], 32);
    memcpy(nl + 32, tka_fixture_pub[0], 32);
    ipn_profile_fixture_write(path, node, nl);
}

/* An init request trusting fixture key 0 with keys (NULL: a valid list) and the support
 * disablement secret, written on the stack so the raw secret is nowhere in .bss. */
static const char support[] = "a support disablement secret 32B";
static void init_request(char *out, size_t cap, const char *keys)
{
    char pub[48], secret[48], value[48];
    uint8_t v[32];
    memset(v, 7, sizeof v);
    base64_encode(pub, tka_fixture_pub[0], 32);
    base64_encode(secret, (const uint8_t *)support, 32);
    base64_encode(value, v, 32);
    char list[96];
    fmt(list, sizeof list, "[{\"Kind\":1,\"Votes\":1,\"Public\":\"%s\"}]", pub);
    fmt(out, cap, "{\"Keys\":%s,\"DisablementValues\":[\"%s\"],\"SupportDisablement\":\"%s\"}",
        keys ? keys : list, value, secret);
}

/* Whether init's support disablement secret is in .bss, raw or as base64. */
static int secret_in_bss(void)
{
    char text[48];
    base64_encode(text, (const uint8_t *)support, 32);
    return in_bss(support, 32) || in_bss(text, strlen(text));
}

/* Runs an init whose finish RPC control answers with reply. */
static void init_finish(struct tka_answer *a, const char *reply)
{
    char body[512];
    int calls = a->calls;
    init_request(body, sizeof body, NULL);
    ipn_tka_change(IPN_TKA_INIT, body, strlen(body), tka_answer_done, a);
    memset(body, 0, sizeof body);
    answer("/machine/tka/init/begin", "{\"NeedSignatures\":null}");
    CHECK(a->calls == calls && secret_in_bss()); /* held while the change runs */
    answer("/machine/tka/init/finish", reply);
}

/* init's support disablement secret is wiped when the change ends, on every path. */
static void init_forgets_secret(void)
{
    char body[512];
    struct tka_answer a = {0};
    init_finish(&a, "{}");
    CHECK(a.calls == 1 && a.result == IPN_TKA_CHANGE_DONE && !secret_in_bss());
    init_finish(&a, "not JSON");
    CHECK(a.calls == 2 && a.result == IPN_TKA_CHANGE_FAILED && !secret_in_bss());

    init_request(body, sizeof body, NULL);
    ipn_tka_change(IPN_TKA_INIT, body, strlen(body), tka_answer_done, &a);
    answer("/machine/tka/init/begin", "not JSON");
    CHECK(a.calls == 3 && a.result == IPN_TKA_CHANGE_FAILED && !secret_in_bss());

    init_request(body, sizeof body, "5");
    ipn_tka_change(IPN_TKA_INIT, body, strlen(body), tka_answer_done, &a);
    CHECK(a.calls == 4 && a.result == IPN_TKA_CHANGE_BAD_REQUEST && !secret_in_bss());
}

/* Zeroes the dead stack below the caller. Loading and saving the profile's prefs leave its
 * lock key's text there, which is not what wrap_forgets_lock_key looks for. */
static __attribute__((noinline)) void scrub_dead_stack(void)
{
    char below[65536];
    crypto_wipe(below, sizeof below);
}

/* wrap-preauth-key's lock key text is wiped from the stack whether the body parses or not. */
static void wrap_forgets_lock_key(void)
{
    scrub_dead_stack();
    char body[TKA_AUTHKEY_MAX + 256], hex[129];
    uint8_t k[64];
    memcpy(k, tka_fixture_seed[0], 32);
    memcpy(k + 32, tka_fixture_pub[0], 32);
    hex_encode(hex, k, 64);
    size_t n =
        fmt(body, sizeof body, "{\"TSKey\":\"tskey-auth-k1\",\"TKAKey\":\"nlpriv:%s\"}", hex);
    char *last = body + n - 3;
    *last = 'g';
    CHECK(ipn_tka_wrap_parse(body, n) == IPN_TKA_CHANGE_BAD_REQUEST);
    CHECK(!in_dead_stack(hex, 40));
    *last = hex[127];
    CHECK(ipn_tka_wrap_parse(body, n) != IPN_TKA_CHANGE_BAD_REQUEST);
    CHECK(!in_dead_stack(hex, 40));

    char key[TKA_AUTHKEY_MAX + 2];
    struct tka_answer a = {0};
    memset(key, 'k', sizeof key - 1);
    key[sizeof key - 1] = 0;
    n = fmt(body, sizeof body, "{\"TSKey\":\"%s\",\"TKAKey\":\"nlpriv:%s\"}", key, hex);
    ipn_tka_change(IPN_TKA_WRAP_PREAUTH_KEY, body, n, tka_answer_done, &a);
    CHECK(a.calls == 1 && a.result == IPN_TKA_CHANGE_FAILED);
    CHECK_STR(a.text, "this client's limit on wrapped auth key size (1023 bytes) was exceeded");
}

static const char sign[] = "{\"NodeKey\":\"nodekey:"
                           "0101010101010101010101010101010101010101010101010101010101010101\"}";

/* A change waiting for a sync that goes through offer and send, with a netmap inside each
 * exchange, gets the RPC helper before the sync those netmaps start. */
static void change_before_next_sync(const char *head, const char *other)
{
    struct tka_answer a = {0};
    publish_peers(other, 1);
    ipn_tka_change(IPN_TKA_SIGN, sign, strlen(sign), tka_answer_done, &a);
    publish_peers(other, 1);
    answer_offer(other, head, NULL, 0);
    publish_peers(other, 1);
    answer_head("/machine/tka/sync/send", head);
    CHECK(!a.calls && !strcmp(pending_path, "/machine/tka/sign"));
    answer("/machine/tka/sign", "{}");
    CHECK(a.calls == 1 && a.result == IPN_TKA_CHANGE_DONE);
    answer_head("/machine/tka/sync/offer", head); /* then the sync, now up to date */
    CHECK(!pending);
}

/* affected-sigs only reads: a write arriving meanwhile waits for it instead of failing, and
 * runs before a read that arrives after it. A second read at once is refused. */
static void read_does_not_block_write(void)
{
    static const uint8_t key_id[32] = {1};
    struct tka_answer read = {0}, write = {0}, again = {0};
    ipn_tka_change(IPN_TKA_AFFECTED_SIGS, (const char *)key_id, 32, tka_answer_done, &read);
    CHECK_STR(pending_path, "/machine/tka/affected-sigs");
    ipn_tka_change(IPN_TKA_SIGN, sign, strlen(sign), tka_answer_done, &write);
    ipn_tka_change(IPN_TKA_AFFECTED_SIGS, (const char *)key_id, 32, tka_answer_done, &again);
    CHECK(!write.calls && again.calls == 1 && again.result == IPN_TKA_CHANGE_FAILED);
    answer("/machine/tka/affected-sigs", "{\"Signatures\":null}");
    CHECK(read.calls == 1 && read.result == IPN_TKA_CHANGE_DONE && !strcmp(read.text, "null"));
    CHECK(!write.calls && !strcmp(pending_path, "/machine/tka/sign"));
    ipn_tka_change(IPN_TKA_AFFECTED_SIGS, (const char *)key_id, 32, tka_answer_done, &again);
    answer("/machine/tka/sign", "{}");
    CHECK(write.calls == 1 && write.result == IPN_TKA_CHANGE_DONE);
    answer("/machine/tka/affected-sigs", "{\"Signatures\":[]}");
    CHECK(again.calls == 2 && again.result == IPN_TKA_CHANGE_DONE && !pending);
}

/* A sign change whose RPC control ends with status and n bytes of body (NULL: none) fails
 * with want after the change's prefix. */
static void sign_fails(unsigned status, const char *body, size_t n, const char *want)
{
    struct tka_answer a = {0};
    ipn_tka_change(IPN_TKA_SIGN, sign, strlen(sign), tka_answer_done, &a);
    control_rpc_cb *cb = pending;
    CHECK(cb && !strcmp(pending_path, "/machine/tka/sign"));
    pending = NULL;
    if (body)
        memcpy(reply_buf, body, n < reply_cap ? n : 0);
    cb(NULL, status, body ? reply_buf : NULL, n);
    char text[256];
    fmt(text, sizeof text, "signing failed: %s", want);
    CHECK(a.calls == 1 && a.result == IPN_TKA_CHANGE_FAILED && !strcmp(a.text, text));
}

/* What a change says for each way its RPC fails: over our reply bound, and failures the
 * reference shares (no reply, a status other than 200, a 200 that is not JSON). */
static void rpc_failures(void)
{
    sign_fails(200, "", reply_cap, "this client's limit on sync reply size (24 KiB) was exceeded");
    sign_fails(0, NULL, 0, "resp: no reply from the control server");
    sign_fails(500, "oops", 4, "request returned (500): oops");
    sign_fails(200, "nope", 4, "decoding JSON: unexpected reply");
}

int main(void)
{
    static struct tka_fixture_aum genesis;
    static struct tka_aum aum;
    char head[TKA_HASH_TEXT], other[TKA_HASH_TEXT];
    struct tka_answer first = {0}, second = {0}, cancelled = {0};
    struct tka_hash hash;
    char dir[256], path[256], tmp[264];
    scratch_unused_file(dir, path, sizeof path, "unit_ipn_tka_change.state");
    tka_fixture_keys();
    profile(path);
    ipn_tka_start();
    tka_fixture_genesis(&genesis, 2);
    tka_fixture_load(&aum, &genesis, &hash);
    tka_hash_text(head, &hash);
    memset(other, 'A', TKA_HASH_TEXT - 1);
    other[TKA_HASH_TEXT - 1] = 0;

    /* A change waits for the sync's bootstrap; a second one is refused. */
    publish_peers(head, 1);
    ipn_tka_change(IPN_TKA_SIGN, sign, strlen(sign), tka_answer_done, &first);
    ipn_tka_change(IPN_TKA_MODIFY, "{}", 2, tka_answer_done, &second);
    CHECK(!first.calls && second.calls == 1 && second.result == IPN_TKA_CHANGE_FAILED);
    CHECK_STR(second.text,
              "tailnet-lock modify failed: modify tailnet-lock keys: another "
              "tailnet lock change is in progress");
    publish_peers(head, 1); /* a netmap inside each of the sync's exchanges */
    answer_bootstrap(&genesis);
    /* The sync goes on to its offer while the change still waits; then the change runs
     * before the sync those netmaps ask for. */
    publish_peers(head, 1);
    answer_head("/machine/tka/sync/offer", head);
    CHECK(ipn_tka_active() && !first.calls && !strcmp(pending_path, "/machine/tka/sign"));

    /* A netmap during the change's RPC syncs once it ends. */
    publish_peers(other, 1);
    answer("/machine/tka/sign", "{}");
    CHECK(first.calls == 1 && first.result == IPN_TKA_CHANGE_DONE);
    CHECK(pending && !strcmp(pending_path, "/machine/tka/sync/offer"));

    /* A change cancelled while it waits never answers, and the next one is accepted. */
    ipn_tka_change(IPN_TKA_SIGN, sign, strlen(sign), tka_answer_done, &cancelled);
    ipn_tka_change_cancel(&cancelled);
    answer_head("/machine/tka/sync/offer", head);
    CHECK(!cancelled.calls && !pending);
    ipn_tka_change(IPN_TKA_SIGN, "nope", 4, tka_answer_done, &cancelled);
    CHECK(cancelled.calls == 1 && cancelled.result == IPN_TKA_CHANGE_BAD_REQUEST);
    change_before_next_sync(head, other);
    read_does_not_block_write();
    rpc_failures();
    init_forgets_secret();
    wrap_forgets_lock_key();

    /* local-disable saves the refused state ID before it removes anything: when the state
     * file cannot be written it fails and keeps the authority. */
    fmt(tmp, sizeof tmp, "%s.tmp", path);
    rmdir(tmp);
    CHECK(!mkdir(tmp, 0700)); /* the store writes through path.tmp */
    const char *err = ipn_tka_local_disable();
    CHECK(err && !strcmp(err, "saving prefs: could not write the state file"));
    CHECK(ipn_tka_active() && !ipn_current_prefs()->persist.raw_disallowed_tka_state_ids[0]);
    CHECK(!rmdir(tmp));

    /* local-disable forgets the authority and refuses its state ID from now on. */
    CHECK(!ipn_tka_local_disable() && !ipn_tka_active());
    CHECK_STR(ipn_current_prefs()->persist.raw_disallowed_tka_state_ids, "[\"0:0\"]");
    CHECK_STR(ipn_tka_local_disable(), "tailnet-lock is not active");
    scratch_remove(dir);
    return 0;
}
