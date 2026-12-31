/* What tailscale lock's commands share (cli_lock.c, cli_lock_decode.c, cli_lock_status.c,
 * cli_lock_log.c, cli_lock_init.c, cli_lock_change.c, cli_lock_revoke.c, cli_lock_wrap.c). */
#ifndef SUBSCALE_CLI_LOCK_H
#define SUBSCALE_CLI_LOCK_H
#include "base/fmt.h"
#include "base/key.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include <stddef.h>
#include <stdint.h>

/* The output the --json flag asks for, a jsonoutput.SchemaVersion: text when it is unset or
 * false, else JSON in the schema version it names (1 for true). */
enum cli_lock_format {
    CLI_LOCK_TEXT,
    CLI_LOCK_JSON
};
enum cli_lock_format cli_lock_json(int64_t *version);
/* key.NLPublic.CLIString: "tlpub:" and the key in hex. */
enum {
    CLI_LOCK_KEY_TEXT_MAX = sizeof "tlpub:" + 64
};
static inline void cli_lock_key_text(char out[CLI_LOCK_KEY_TEXT_MAX], const struct nl_public *k)
{
    fmt_key(out, "tlpub:", k->b);
}
/* The FailClosed member of tka/status: the daemon's tailnet-lock health warning. */
enum {
    CLI_LOCK_FAIL_CLOSED = 160
};
/* tka/status, ipnstate.TailnetLockStatus, decoded once. The lists and the node's signature
 * stay views into the response body, valid until the next request; the rest is copied, so
 * the value has a fixed size (about 400 bytes) however many peers the status lists. A view is
 * {0} when its member is absent or null, and when a list or signature has the wrong kind. */
struct cli_lock_status {
    struct cli_json_view node_key; /* NodeKey as sent, which --json passes through */
    struct cli_json_view signature, trusted, visible, filtered, state_id;
    struct nl_public pub;    /* PublicKey; zero when absent or not a key */
    struct node_public node; /* NodeKey, when has_node */
    struct tka_hash head;    /* when has_head */
    uint8_t enabled, node_key_signed, has_node, has_head;
    char fail_closed[CLI_LOCK_FAIL_CLOSED];
};
/* localClient.TailnetLockStatus: GET tka/status and decode it into st; cli_fail's 1 on
 * failure. */
int cli_lock_get_status(struct cli_lock_status *st);
/* The decoding of a valid tka/status body into st (cli_lock_decode.c): 0, or cli_fail's 1
 * with the reference's error for a Head that is not a [32]byte. */
int cli_lock_decode_status(struct cli_json_view body, struct cli_lock_status *st);
/* A []byte member, base64 in JSON, into out; its length, 0 when unset or longer than cap. */
size_t cli_lock_bytes_member(struct cli_json_view obj, const char *key, uint8_t *out, size_t cap);
/* A signature's []byte member: a node key is 34 bytes, the others 32. len is 0 when the
 * member is unset or longer than CLI_LOCK_BYTES_MAX. */
enum {
    CLI_LOCK_BYTES_MAX = 66
};
struct cli_lock_bytes {
    uint8_t b[CLI_LOCK_BYTES_MAX];
    size_t len;
};
/* One level of a tka.NodeKeySignature. */
struct cli_lock_nks {
    char kind[16]; /* SigKind's String */
    struct cli_lock_bytes pubkey, key_id, wrapping, signature;
    struct cli_json_view nested; /* the signature this one wraps, or {0} */
};
void cli_lock_decode_nks(struct cli_json_view sig, struct cli_lock_nks *out);
/* An ipnstate.TKAKey: its key (zero when not one) and its other members as sent, or {0}. */
struct cli_lock_key {
    struct nl_public pub;
    struct cli_json_view kind, votes, meta;
};
struct cli_lock_key cli_lock_decode_key(struct cli_json_view key);
/* An ipnstate.TKAPeer's members as sent, or {0}; signature only when it is an object. */
struct cli_lock_peer {
    struct cli_json_view id, name, ips, node_key, signature;
};
struct cli_lock_peer cli_lock_decode_peer(struct cli_json_view peer);
/* runTailnetLockStatus after its arguments are checked (cli_lock_status.c). */
int cli_lock_print_status(enum cli_lock_format format, int64_t version);
/* Formatted text to stdout; a line is cut at 1 KiB. */
void cli_lock_out(const char *f, ...);
/* JSON written through the returned writer, printed on close as json.Encoder with a
 * two-space indent does. One at a time. */
struct json_w *cli_lock_json_open(void);
void cli_lock_json_close(void);

/* A []tka.Key JSON array, or null when n is 0, as client/local encodes it. */
void cli_lock_keys_json(struct json_w *w, const struct tka_key *keys, unsigned n);
/* A tka request: a JSON object POSTed to /localapi/v0/<path>, expecting status want. fail is
 * client/local's prefix for its error, such as "error: ". */
struct cli_lock_request {
    const char *path;
    unsigned want;
    const char *fail;
};
/* Writes the request object's members from ctx; the braces are written around them. */
typedef void cli_lock_writer(struct json_w *w, const void *ctx);
/* Builds the body with write in the scratch buffer, POSTs it, wipes it and gives the buffer
 * back before it returns. 0, or cli_fail's 1 with q.fail and the error text. */
int cli_lock_post(struct cli_lock_request q, cli_lock_writer *write, const void *ctx,
                  struct lc_response *r);
/* runTskeyWrapCmd: lock tskey-wrap's arguments, or lock sign's when the first is an auth key
 * (cli_lock_wrap.c). */
int cli_lock_tskey_wrap(int argc, char **argv);
/* The JSON for a []byte: n bytes at p in base64, or null when p is NULL (a nil slice). */
void cli_lock_bytes_json(struct json_w *w, const uint8_t *p, size_t n);
#endif
