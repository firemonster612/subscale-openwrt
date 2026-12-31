/* Tailnet lock's interface for LocalAPI and c2n: its status and log, and the changes a client
 * asks for. */
#ifndef SUBSCALE_IPN_TKA_H
#define SUBSCALE_IPN_TKA_H
#include "tka/tka.h"
#include <stddef.h>
#include <stdint.h>

struct json_w;
#ifndef UTS_OMIT_TAILNETLOCK
/* What LocalAPI and c2n read of tailnet lock (ipn_tka_status.c), as compact JSON. Whether
 * the current profile has an authority (LocalBackend.tka); the ipnstate.TailnetLockStatus;
 * and the newest log messages that fit c2n's fixed tslockjsonv1.LogResponse body. */
enum {
    IPN_TKA_SIGNATURE_TEXT_MAX = TKA_NKS_TEXT_MAX
};
int ipn_tka_active(void);
void ipn_tka_status(struct json_w *w);
void ipn_tka_self_signature(char *out, size_t cap);
/* Walks the chain present when start ran. Each step writes an update and returns 1,
 * or closes the document and returns 0. A read failure overflows w. */
struct ipn_tka_log_cursor {
    struct tka_hash next;
    unsigned remaining;
    uint8_t started;
};
void ipn_tka_log_start(struct ipn_tka_log_cursor *c, int64_t limit);
int ipn_tka_log_step(struct json_w *w, struct ipn_tka_log_cursor *c);
void ipn_tka_log_v1(struct json_w *w, int64_t limit);
/* Tailnet lock's changes (ipn_tka_change.c and the files of its table), as
 * LocalBackend.TailnetLock{Init,Sign,Modify,AffectedSigs,Disable,GenerateRecoveryAUM,
 * CosignRecoveryAUM,SubmitRecoveryAUM,WrapPreauthKey} given a LocalAPI request body
 * (affected-sigs: the raw key ID, at most IPN_TKA_KEY_ID_MAX bytes; disable: the raw secret;
 * co-sign and submit: the AUM's CBOR). A write (all but affected-sigs) and a read
 * (affected-sigs) each wait their turn behind a sync or each other; a second write, or a
 * second read, while one is queued or running fails at once. done runs exactly once:
 * IPN_TKA_CHANGE_DONE with the reply's body (affected-sigs' signatures as JSON, an AUM's CBOR,
 * the wrapped key; nothing for the others), IPN_TKA_CHANGE_BAD_REQUEST with the route's text
 * for a body that does not decode, IPN_TKA_CHANGE_FORBIDDEN for init without the tailnet-lock
 * capability, or a failure with the reference's error text as its LocalAPI route writes it
 * ("signing failed: ..."): IPN_TKA_CHANGE_FAILED where the route answers 500,
 * IPN_TKA_CHANGE_REJECTED where it answers 400 (disable). */
enum {
    IPN_TKA_KEY_ID_MAX = 64 /* an ed25519 key ID is 32 bytes */
};
enum ipn_tka_change_op {
    IPN_TKA_INIT,
    IPN_TKA_SIGN,
    IPN_TKA_MODIFY,
    IPN_TKA_AFFECTED_SIGS,
    IPN_TKA_DISABLE,
    IPN_TKA_GENERATE_RECOVERY,
    IPN_TKA_COSIGN_RECOVERY,
    IPN_TKA_SUBMIT_RECOVERY,
    IPN_TKA_WRAP_PREAUTH_KEY
};
enum ipn_tka_result {
    IPN_TKA_CHANGE_DONE,
    IPN_TKA_CHANGE_BAD_REQUEST,
    IPN_TKA_CHANGE_FORBIDDEN,
    IPN_TKA_CHANGE_FAILED,
    IPN_TKA_CHANGE_REJECTED
};
typedef void ipn_tka_change_done(void *ctx, enum ipn_tka_result result, const char *text, size_t n);
void ipn_tka_change(enum ipn_tka_change_op op, const char *body, size_t n,
                    ipn_tka_change_done *done, void *ctx);
/* ctx's change answers nobody: its client went away. */
void ipn_tka_change_cancel(void *ctx);
/* TailnetLockForceLocalDisable: NULL, or the error. */
const char *ipn_tka_local_disable(void);
/* TailnetLockVerifySigningDeeplink: the request body ({"URL": ...}) is kept by
 * deeplink_request (0, or -1 when it does not decode), then verify writes
 * tka.DeeplinkValidationResult. */
int ipn_tka_deeplink_request(const char *body, size_t n);
void ipn_tka_verify_deeplink(struct json_w *w);
/* During shutdown, kill and reap the KDF child without delivering its result. */
void ipn_tka_kdf_stop(void);
#else
enum {
    IPN_TKA_SIGNATURE_TEXT_MAX = 1
};
static inline int ipn_tka_active(void)
{
    return 0;
}
static inline void ipn_tka_status(struct json_w *w)
{
    (void)w;
}
static inline void ipn_tka_self_signature(char *out, size_t cap)
{
    if (cap)
        out[0] = 0;
}
static inline void ipn_tka_kdf_stop(void)
{
}
#endif
#endif
