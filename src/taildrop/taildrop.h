/* Fixed-budget Taildrop storage, filename rules and tailnet authorization. */
#ifndef SUBSCALE_TAILDROP_H
#define SUBSCALE_TAILDROP_H
#include "netmap/netmap.h"
#include <dirent.h>
#include <stddef.h>
#include <stdint.h>

enum {
    TAILDROP_INCOMING_MAX = 2,
    TAILDROP_OUTGOING_MAX = 2,
    TAILDROP_BUFFER_SIZE = 4096,
    TAILDROP_HASH_BLOCK = 64 << 10,
    TAILDROP_NAME_MAX = 255,
    /* Storage for an inbox file name, a sender's partial name included, and its NUL. */
    TAILDROP_NAME_SIZE = TAILDROP_NAME_MAX + 1,
    /* Bytes taildrop_finish reads per call while comparing with an existing file. */
    TAILDROP_FINISH_READ_MAX = 65536,
    /* A failed file operation's text, with the inbox path redacted as the reference does. */
    TAILDROP_ERROR_SIZE = 256
};

#define TAILDROP_NO_STORAGE_TEXT "Taildrop disabled; no storage directory"

enum taildrop_result {
    TAILDROP_OK,
    TAILDROP_PENDING,
    TAILDROP_INVALID_NAME,
    TAILDROP_NO_STORAGE,
    TAILDROP_CONFLICT,
    TAILDROP_IO,
    TAILDROP_BUSY,
    TAILDROP_NOT_FOUND
};
struct taildrop_upload;
struct json_w;
/* Configure before login. An empty directory disables persistent storage. */
void taildrop_init(const char *statedir, const char *state);
/* Select the logged-in user's inbox, preserving in-flight directory ownership. */
void taildrop_reconfig(int64_t user, const char *login);
void taildrop_set_notify(void (*notify)(void));
/* State values are borrowed until the next write. */
void taildrop_set_state(const char *(*read)(const char *, size_t *),
                        int (*write)(const char *, const char *, size_t));
int taildrop_has_files_waiting(void);
void taildrop_write_incoming(struct json_w *w);
int taildrop_enabled(const struct netmap *map);
int taildrop_has_storage(void);
int taildrop_can_receive(const struct netmap *map, const struct nm_node *peer,
                         const struct netaddr *source);
/* ipnstate.TaildropTargetStatus, serialized in status replies. */
enum taildrop_target_status {
    TAILDROP_TARGET_UNKNOWN,
    TAILDROP_TARGET_AVAILABLE,
    TAILDROP_TARGET_NO_NETMAP,
    TAILDROP_TARGET_IPN_NOT_RUNNING,
    TAILDROP_TARGET_MISSING_CAP,
    TAILDROP_TARGET_OFFLINE,
    TAILDROP_TARGET_NO_PEER_INFO,
    TAILDROP_TARGET_UNSUPPORTED_OS,
    TAILDROP_TARGET_NO_PEERAPI,
    TAILDROP_TARGET_OWNED_BY_OTHER_USER
};
enum taildrop_target_status taildrop_target_status(const struct netmap *map,
                                                   const struct nm_node *peer);
int taildrop_target(const struct netmap *map, const struct nm_node *peer);
/* URL decoding rejects embedded NULs before this filename check. */
enum taildrop_result taildrop_name(const char *name);
enum taildrop_result taildrop_next_name(char *out, size_t cap, const char *name);
enum taildrop_result taildrop_begin(struct taildrop_upload **out, const char *id, const char *name,
                                    int64_t offset, int64_t length);
enum taildrop_result taildrop_write(struct taildrop_upload *upload, const uint8_t *data,
                                    size_t len);
/* Reads at most TAILDROP_FINISH_READ_MAX bytes per call. PENDING retains ownership; call again on a
 * later event-loop turn. Any other result releases the upload. */
enum taildrop_result taildrop_finish(struct taildrop_upload *upload);
/* Keep interrupted bytes under the sender's partial name for resumption. */
void taildrop_abort(struct taildrop_upload *upload);
/* Open a regular inbox file. Caller closes *fd. On TAILDROP_IO, error holds the reference's
 * "open" failure text. */
enum taildrop_result taildrop_open(const char *name, int *fd, int64_t *size,
                                   char error[TAILDROP_ERROR_SIZE]);
/* Open a sender's partial for reading. NOT_FOUND when that sender has none under name. */
enum taildrop_result taildrop_partial(const char *id, const char *name, int *fd);
/* Delete a waiting file; a missing one is OK. On TAILDROP_IO, error holds the reference's
 * "remove" failure text. */
enum taildrop_result taildrop_delete(const char *name, char error[TAILDROP_ERROR_SIZE]);
/* What one taildrop_list or taildrop_partials_next call found. */
enum taildrop_listed {
    TAILDROP_LIST_ERROR = -1,
    TAILDROP_LIST_END,
    TAILDROP_LIST_ENTRY,
    /* Read a batch of entries without finishing; call again on a later loop turn. */
    TAILDROP_LIST_PENDING
};
/* The waiting file after cursor, lexically; cursor starts empty. */
enum taildrop_listed taildrop_list(char cursor[TAILDROP_NAME_SIZE], int64_t *size);

enum {
    /* Directory entries one taildrop_partials_next call reads before it yields. */
    TAILDROP_PARTIALS_SCAN = 64,
    /* Bytes of sorted names, and the names, in one batch. */
    TAILDROP_PARTIALS_BYTES = 864,
    TAILDROP_PARTIALS_MAX = 32,
    TAILDROP_SUFFIX_SIZE = 80
};
/* One sender's partials, listed in one pass over the inbox. Each batch of names is sorted
 * before it is handed out, so the list is sorted, as the reference's is, whenever it fits
 * one batch: up to TAILDROP_PARTIALS_MAX names and at least 3 of the longest. */
struct taildrop_partials {
    DIR *dir;
    uint16_t used;
    uint8_t count, next;
    /* Offsets in names, in sorted order. */
    uint16_t sorted[TAILDROP_PARTIALS_MAX];
    char suffix[TAILDROP_SUFFIX_SIZE];
    char names[TAILDROP_PARTIALS_BYTES];
};
/* Start listing id's partials. A listing that fails to start, as for an invalid id, is
 * empty. */
void taildrop_partials_open(struct taildrop_partials *l, const char *id);
/* ENTRY sets *name, borrowed until the next call. END closes the listing. */
enum taildrop_listed taildrop_partials_next(struct taildrop_partials *l, const char **name);
/* Release a listing that has not ended. */
void taildrop_partials_close(struct taildrop_partials *l);
#endif
