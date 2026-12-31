/* Private to src/ipn/: tailnet lock's backend state, shared by the authority (ipn_tka.c), the
 * peer filter (ipn_tka_filter.c), synchronization with control (ipn_tka_sync.c), the control
 * RPCs and their lease (ipn_tka_rpc.c) and the LocalAPI changes (ipn_tka_change.c and the
 * files of its table). */
#ifndef SUBSCALE_IPN_TKA_INTERNAL_H
#define SUBSCALE_IPN_TKA_INTERNAL_H
#include "base/fmt.h"
#include "ipn/ipn.h"
#include "ipn/ipn_tka.h"
#include "netmap/netmap.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_sign.h"
#include "tka/tka_store.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* LocalBackend.tka, which ipn_tka.c alone opens, bootstraps and drops: the current profile's
 * authority, meaningful only while ipn_tka_active; the store that keeps it, which the sync
 * and the LocalAPI changes update through tka; and the profile it was last opened for. */
struct tka_authority *ipn_tka_authority(void);
struct tka_store *ipn_tka_store(void);
const char *ipn_tka_profile(void);

/* How building or updating the authority ended: as the reference's would (OK or FAILED), or
 * stopped by one of our bounds (OVER_LIMIT), whose TKA_LIMIT_* or IPN_TKA_LIMIT_* text is
 * limit. */
enum ipn_tka_end {
    IPN_TKA_OK,
    IPN_TKA_FAILED,
    IPN_TKA_OVER_LIMIT
};
struct ipn_tka_outcome {
    enum ipn_tka_end end;
    const char *limit; /* set only when end is IPN_TKA_OVER_LIMIT */
};
static inline struct ipn_tka_outcome ipn_tka_outcome_ok(void)
{
    return (struct ipn_tka_outcome){IPN_TKA_OK, NULL};
}
/* A failure: over the bound limit names, or one the reference shares when limit is NULL. */
static inline struct ipn_tka_outcome ipn_tka_outcome_failed(const char *limit)
{
    return (struct ipn_tka_outcome){limit ? IPN_TKA_OVER_LIMIT : IPN_TKA_FAILED, limit};
}
/* The outcome of a tka call that returned rc. */
struct ipn_tka_outcome ipn_tka_outcome_of(int rc);

/* The tailnet-lock health warning while one of our bounds keeps every peer out, or NULL;
 * borrowed until the next call. */
const char *ipn_tka_fail_closed(void);
/* ipn_tka.c's one AUM buffer, free between a bootstrap and a log read. */
struct tka_aum *ipn_tka_aum(void);
/* A node's KeySignature, decoded into out; its length, or 0 when it has none. */
size_t ipn_tka_key_signature(const struct netmap *m, const struct nm_node *n,
                             uint8_t out[TKA_NKS_MAX]);
/* The peer filter (ipn_tka_filter.c), setting a bit of drop, by peer position, for each peer
 * it drops. hold drops every peer subject to tailnet lock; judge drops each whose signature
 * the active authority does not accept or a rotation made obsolete, and returns whether the
 * self node's own signature fails (it is locked out). While control names a head the
 * authority lacks and no sync attempt for it has ended (synced), judge keeps only node keys
 * it kept before (restricted, until forget). */
void ipn_tka_filter_hold(const struct netmap *m, uint8_t *drop);
bool ipn_tka_filter_judge(const struct netmap *m, uint8_t *drop);
void ipn_tka_filter_synced(const struct tka_hash *head);
bool ipn_tka_filter_restricted(void);
void ipn_tka_filter_forget(void);
/* capTailnetLock: the self node may take part in tailnet lock. */
int ipn_tka_capable(const struct netmap *m);
/* tkaSyncIfNeeded, asynchronously; ipn_tka_synced runs when an exchange it started ends. A
 * netmap that comes while one runs is synced after it. */
void ipn_tka_sync(const struct netmap *m);
/* Ends a sync attempt for control's head head, or one with nothing to exchange (NULL);
 * changed: the authority was built or its head moved. */
void ipn_tka_synced(const struct tka_hash *head, int changed, struct ipn_tka_outcome outcome);
/* Drop the authority. The next netmap updates the published peers, health and control head. */
void ipn_tka_locally_disabled(void);
/* tkaApplyDisablementLocked's end: the authority's store is removed (0), or it stays (-1).
 * A tailnet locked again holds peers back until its bootstrap, as before the first one. */
int ipn_tka_disabled(void);
/* tkaBootstrapFromGenesisLocked from the GenesisAUM field of control's reply; an outcome,
 * after logging why it failed. */
struct ipn_tka_outcome ipn_tka_bootstrap(const char *field, size_t n);

/* Control's tailnet lock RPCs (/machine/tka/...), one exchange at a time, in buffers
 * ipn_tka_rpc.c owns. Requests carry the AUMs control lacks, replies those we lack. */
#define IPN_TKA_REQUEST_KIB 12
#define IPN_TKA_REPLY_KIB 24
#define IPN_TKA_LIMIT_REQUEST "sync request size (" FMT_TEXT(IPN_TKA_REQUEST_KIB) " KiB)"
#define IPN_TKA_LIMIT_REPLY "sync reply size (" FMT_TEXT(IPN_TKA_REPLY_KIB) " KiB)"
/* The lease on the helper (see ipn_tka_rpc.c). claim makes it the caller's at once (HELD)
 * when it is free; otherwise granted(who) runs once it is, after the claims made before
 * (QUEUED). Claiming again while holding or waiting is REFUSED. release gives the helper, or
 * a place in the queue, up; the next waiter's granted runs before it returns. */
enum ipn_tka_owner {
    IPN_TKA_SYNC_LEASE,
    IPN_TKA_WRITE_LEASE,
    IPN_TKA_READ_LEASE,
    IPN_TKA_OWNERS
};
enum ipn_tka_claim {
    IPN_TKA_HELD,
    IPN_TKA_QUEUED,
    IPN_TKA_REFUSED
};
typedef void ipn_tka_granted(enum ipn_tka_owner who);
enum ipn_tka_claim ipn_tka_rpc_claim(enum ipn_tka_owner who, ipn_tka_granted *granted);
void ipn_tka_rpc_release(enum ipn_tka_owner who);
/* TKA_AUM_MAX bytes of scratch for the holder's reply processing. */
uint8_t *ipn_tka_rpc_scratch(enum ipn_tka_owner who);
/* A 200 reply holding one JSON value; body[n] is NUL. */
typedef void ipn_tka_rpc_reply(const char *body, size_t n);
/* Any other reply, or none (status 0, body NULL); body[n] is NUL. limit is IPN_TKA_LIMIT_*
 * when the request or reply did not fit, else NULL. */
typedef void ipn_tka_rpc_error(unsigned status, const char *body, size_t n, const char *limit);
/* The request writer, with Version and NodeKey written, for the lease's holder between its
 * exchanges (inside a reply or error callback included). */
struct json_w *ipn_tka_rpc_begin(enum ipn_tka_owner who);
/* Ends the request begun last and sends it to path. done or failed runs once, failed at
 * once when the request cannot be sent. */
void ipn_tka_rpc_send(const char *path, ipn_tka_rpc_reply *done, ipn_tka_rpc_error *failed);
/* tka_missing_aums' callback: an AUM as a JSON string to ctx, a struct json_w. */
int ipn_tka_rpc_put_aum(void *ctx, const struct tka_aum *a);
/* An AUM from a JSON string of base64 into out; an outcome. */
struct ipn_tka_outcome ipn_tka_rpc_load_aum(const char *v, size_t n, struct tka_aum *out);
/* How an RPC failed, as the reference's tka RPC helpers word it. */
void ipn_tka_rpc_error_text(char *out, size_t cap, unsigned status, const char *body, size_t n,
                            const char *limit);

/* The LocalAPI change being run (ipn_tka_change.c). Requests carry keys and []byte values
 * as JSON; a list of them is kept as CBOR items in the change's buffer. */
enum {
    IPN_TKA_LIST_MAX = 128 /* items of all a request's lists */
};
struct ipn_tka_list {
    unsigned first, n;
};
/* Member name of a JSON object, a list (or null) of items that item (tka_key_from_json for
 * tka.Keys, tka_bytes_from_json for []byte values) decodes into the buffer; 0 or -1. */
typedef size_t ipn_tka_item_parse(const char *v, size_t n, uint8_t *out, size_t cap);
int ipn_tka_list_parse(const char *obj, size_t size, const char *name, ipn_tka_item_parse *item,
                       struct ipn_tka_list *out);
/* The raw body of n bytes copied into the buffer, valid until the change ends; NULL when it
 * does not fit. */
const uint8_t *ipn_tka_raw_parse(const char *body, size_t n);
/* A []byte member (base64; absent or null is empty) of at most cap bytes, decoded into the
 * buffer; *out and *len are valid until the change ends. 0 or -1. */
int ipn_tka_bytes_parse(const char *obj, size_t size, const char *name, size_t cap,
                        const uint8_t **out, size_t *len);
/* Item i of l and its length, valid until the next change is parsed. */
const uint8_t *ipn_tka_list_item(const struct ipn_tka_list *l, unsigned i, size_t *len);
/* The list's items back to back. */
const uint8_t *ipn_tka_list_bytes(const struct ipn_tka_list *l, size_t *len);
/* Ends the running change with its answer; fail formats the text of IPN_TKA_CHANGE_FAILED
 * after the change's prefix, and rpc_failed is an ipn_tka_rpc_error that fails it. */
void ipn_tka_change_end(enum ipn_tka_result result, const char *text, size_t n);
/* An ipn_tka_rpc_reply that ends the change as done, with an empty answer, whatever control
 * replied. */
void ipn_tka_change_done_empty(const char *body, size_t n);
void ipn_tka_change_fail(const char *f, ...);
void ipn_tka_change_rpc_failed(unsigned status, const char *body, size_t n, const char *limit);
/* The longest text a change fails with. */
#define IPN_TKA_ERROR_MAX 512
/* The reference's texts for a change tailnet lock cannot make. */
#define IPN_TKA_NOT_ACTIVE "tailnet-lock is not active"
#define IPN_TKA_NO_NODE_KEY "no node-key: is tailscale logged in?"
#define IPN_TKA_MISSING_NETMAP "missing netmap: verify that you are logged in"
/* Persist.DisallowedTKAStateIDs' entry for an authority: "<StateID1>:<StateID2>". */
enum {
    IPN_TKA_STATE_ID_TEXT = 48
};
void ipn_tka_state_id_text(char out[IPN_TKA_STATE_ID_TEXT], uint64_t id1, uint64_t id2);
/* The signer (key.NLPrivate) of the current prefs; 0 when it has none. Whether the authority
 * trusts it. */
int ipn_tka_signer(struct tka_signer *s);
int ipn_tka_trusted(const struct tka_signer *s);
/* The changes ipn_tka_change.c's table runs: parse returns an ipn_tka_result, and run starts
 * the change once it holds the lease. LocalBackend.TailnetLockInit (ipn_tka_init.c), Sign
 * and AffectedSigs (ipn_tka_sign.c), Modify (ipn_tka_modify.c), Disable (ipn_tka_disable.c)
 * and the rest below. */
enum ipn_tka_result ipn_tka_init_parse(const char *body, size_t n);
void ipn_tka_init_run(void);
enum ipn_tka_result ipn_tka_sign_parse(const char *body, size_t n);
void ipn_tka_sign_run(void);
enum ipn_tka_result ipn_tka_affected_parse(const char *body, size_t n);
void ipn_tka_affected_run(void);
enum ipn_tka_result ipn_tka_modify_parse(const char *body, size_t n);
void ipn_tka_modify_run(void);
enum ipn_tka_result ipn_tka_disable_parse(const char *body, size_t n);
void ipn_tka_disable_run(void);
/* TailnetLockGenerateRecoveryAUM, CosignRecoveryAUM and SubmitRecoveryAUM (ipn_tka_recover.c;
 * the last two share a parse) and TailnetLockWrapPreauthKey (ipn_tka_wrap.c). */
enum ipn_tka_result ipn_tka_generate_parse(const char *body, size_t n);
void ipn_tka_generate_run(void);
enum ipn_tka_result ipn_tka_recovery_parse(const char *body, size_t n);
void ipn_tka_cosign_run(void);
void ipn_tka_submit_run(void);
enum ipn_tka_result ipn_tka_wrap_parse(const char *body, size_t n);
void ipn_tka_wrap_run(void);
/* A parse function's refusal with a text other than its route's usual one (copied). */
enum ipn_tka_result ipn_tka_parse_failed(enum ipn_tka_result result, const char *text);

/* Disablement secrets, from LocalAPI or control, of at most this many bytes; the reference's
 * CLI makes 32-byte ones. */
#define IPN_TKA_SECRET_MAX 64
#define IPN_TKA_LIMIT_SECRET "disablement secret size (" FMT_TEXT(IPN_TKA_SECRET_MAX) " bytes)"
/* tkaApplyDisablementLocked with control's DisablementSecret, a JSON []byte (v NULL when
 * absent), for the sync, which holds the lease: a secret whose KDF matches one of the
 * authority's disablement values removes it, anything else is logged as the reference does
 * and leaves it. then runs once that is decided, from the loop or at once. */
void ipn_tka_apply_disablement(const char *v, size_t n, void (*then)(void));
/* tka.DisablementKDF of secret in a forked child (ipn_tka_kdf.c), for the lease's holder, which
 * keeps the lease until done runs from the loop: with the value, or NULL and why the child
 * gave none. 0, or -1 when no child could start, and done does not run. The child wipes its
 * copy of the secret; the caller wipes its own. */
typedef void ipn_tka_kdf_done(const uint8_t *derived, const char *why);
int ipn_tka_kdf(const uint8_t *secret, size_t n, ipn_tka_kdf_done *done);
#endif
