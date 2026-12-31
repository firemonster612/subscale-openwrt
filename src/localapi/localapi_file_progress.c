/* Publish LocalAPI Taildrop transfers on the IPN bus. */
#include "localapi/localapi_file_progress.h"
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/hex.h"
#include "base/loop.h"
#include "base/random.h"
#include "ipn/ipn.h"
#include "localapi/localapi.h"
#include "localapi/localapi_file_manifest.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include "taildrop/taildrop.h"
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

enum {
    FILE_PROGRESS_INTERVAL_NS = 1000000000,
    FILE_PROGRESS_ID_BYTES = 15,
    /* Finished transfers kept for later notifications; the reference keeps every one. */
    FILE_HISTORY_MAX = 1024,
    FILE_HISTORY_BYTES = 256 * 1024,
    /* Leave room for the Notify envelope and chunk framing in the 32 KiB watcher buffer. */
    FILE_HISTORY_NOTIFY_MAX = 28 * 1024
};

struct localapi_file_progress {
    struct localapi_outgoing_file file;
    uint64_t last_notify, last_sample;
    int64_t read, sampled;
    uint8_t busy, visible;
    char id[2 * FILE_PROGRESS_ID_BYTES + 1];
};
static struct localapi_file_progress localapi_file_transfers[TAILDROP_OUTGOING_MAX];
/* Entries are sorted by Started and Name. Inactive entries pack ID, Name and JSON
 * into the history buffer. Live entries are encoded from their transfer. */
static struct file_history_entry {
    struct localapi_file_progress *progress;
    int64_t sec;
    uint32_t nsec;
    uint16_t length, prefix, id_len;
} localapi_file_history[FILE_HISTORY_MAX + TAILDROP_OUTGOING_MAX];
static char localapi_file_history_json[FILE_HISTORY_BYTES];
static unsigned localapi_file_count, localapi_file_active;
/* The node of the profile whose transfers the history holds; empty when none is active. */
static char localapi_file_node[sizeof((struct ipn_prefs *)0)->persist.node_id];
static size_t localapi_file_encoded;

static void outgoing_file(struct json_w *w, const struct localapi_outgoing_file *f)
{
    char time[40];
    gotime_format(time, sizeof time, &f->status.started);
    json_obj(w);
    if (*f->id)
        json_key_str(w, "ID", f->id);
    if (f->peer_len) {
        json_key(w, "PeerID");
        json_str(w, f->peer, f->peer_len);
    }
    if (*f->name)
        json_key_str(w, "Name", f->name);
    json_key_str(w, "Started", time);
    json_key_i64(w, "DeclaredSize", f->status.length);
    json_key_i64(w, "Sent", f->status.sent);
    json_key_bool(w, "Finished", f->status.finished);
    json_key_bool(w, "Succeeded", f->status.succeeded);
    json_obj_end(w);
}

static size_t encoded_size(const struct localapi_outgoing_file *f)
{
    struct json_w w;
    struct json_window window = {0};
    json_w_window(&w, &window);
    outgoing_file(&w, f);
    return w.len;
}

static void history_remove(unsigned i, size_t offset)
{
    struct file_history_entry *entry = &localapi_file_history[i];
    localapi_file_encoded -= entry->length;
    char *at = localapi_file_history_json + offset;
    memmove(at, at + entry->length, localapi_file_encoded - offset);
    localapi_file_count--;
    memmove(entry, entry + 1, (localapi_file_count - i) * sizeof *entry);
}

static void history_trim(unsigned limit, size_t bytes)
{
    unsigned i = 0;
    while (i < localapi_file_count &&
           (localapi_file_count - localapi_file_active > limit || localapi_file_encoded > bytes)) {
        if (localapi_file_history[i].progress)
            i++;
        else
            history_remove(i, 0);
    }
}

static void history_forget_id(const char *id)
{
    size_t offset = 0;
    for (unsigned i = 0; i < localapi_file_count; i++) {
        const struct file_history_entry *entry = &localapi_file_history[i];
        const char *entry_id =
            entry->progress ? entry->progress->file.id : localapi_file_history_json + offset;
        if (!strcmp(entry_id, id)) {
            localapi_file_active -= entry->progress != NULL;
            history_remove(i, offset);
            return;
        }
        offset += entry->length;
    }
}

static void history_write(struct file_history_entry *entry, size_t offset,
                          const struct localapi_outgoing_file *file, size_t json_len)
{
    size_t len = entry->prefix + json_len;
    char *at = localapi_file_history_json + offset;
    memmove(at + len, at, localapi_file_encoded - offset);
    memcpy(at, file->id, entry->id_len);
    memcpy(at + entry->id_len, file->name, entry->prefix - entry->id_len);
    struct json_w w;
    json_w_init(&w, at + entry->prefix, json_len);
    outgoing_file(&w, file);
    localapi_file_encoded += len;
    entry->length = (uint16_t)len;
}

static int history_after(const struct file_history_entry *entry, size_t offset,
                         const struct localapi_outgoing_file *file)
{
    if (entry->sec != file->status.started.sec)
        return entry->sec > file->status.started.sec;
    if (entry->nsec != file->status.started.nsec)
        return entry->nsec > file->status.started.nsec;
    const char *name = entry->progress ? entry->progress->file.name
                                       : localapi_file_history_json + offset + entry->id_len;
    return strcmp(name, file->name) > 0;
}

static void history_add(const struct localapi_outgoing_file *file,
                        struct localapi_file_progress *progress)
{
    size_t id = strlen(file->id) + 1, prefix = id + strlen(file->name) + 1;
    size_t len = progress ? 0 : encoded_size(file);
    history_forget_id(file->id);
    history_trim(FILE_HISTORY_MAX - !progress, FILE_HISTORY_BYTES - (progress ? 0 : prefix + len));
    size_t offset = 0;
    unsigned i = 0;
    while (i < localapi_file_count && !history_after(&localapi_file_history[i], offset, file))
        offset += localapi_file_history[i++].length;
    struct file_history_entry *entry = &localapi_file_history[i];
    memmove(entry + 1, entry, (localapi_file_count++ - i) * sizeof *entry);
    *entry = (struct file_history_entry){.progress = progress,
                                         .sec = file->status.started.sec,
                                         .nsec = file->status.started.nsec,
                                         .prefix = (uint16_t)prefix,
                                         .id_len = (uint16_t)id};
    if (progress)
        localapi_file_active++;
    else
        history_write(entry, offset, file, len);
}

void localapi_taildrop_profile(const struct ipn_prefs *prefs)
{
    int64_t user = prefs ? prefs->persist.user_profile.id : 0;
    const char *node = user ? prefs->persist.node_id : "";
    taildrop_reconfig(user, user ? prefs->persist.user_profile.login_name : "");
    /* The reference clears only when no profile is active. Clearing on every switch keeps one
     * profile's file names out of another's notifications. */
    if (*node && !strcmp(node, localapi_file_node))
        return;
    fmt_copy(localapi_file_node, sizeof localapi_file_node, node);
    history_trim(0, SIZE_MAX);
    for (unsigned i = 0; i < TAILDROP_OUTGOING_MAX; i++)
        localapi_file_transfers[i].visible = 0;
}

static void notify_outgoing(void)
{
    localapi_notify(&(struct ipn_notify){.state = -1, .outgoing_files = 1});
}

static void outgoing_notify(struct localapi_file_progress *p)
{
    p->last_notify = loop_now_ns();
    p->file.status.sent = p->sampled;
    p->visible = 1;
    history_add(&p->file, p);
    notify_outgoing();
}

static struct localapi_file_progress *progress_start(const struct localapi_outgoing_file *file,
                                                     int generate_id)
{
    struct localapi_file_progress *p = NULL;
    for (unsigned i = 0; i < TAILDROP_OUTGOING_MAX; i++)
        if (!localapi_file_transfers[i].busy)
            p = &localapi_file_transfers[i];
    if (!p)
        return NULL;
    *p = (struct localapi_file_progress){.file = *file, .sampled = file->status.sent, .busy = 1};
    if (generate_id) {
        uint8_t id[FILE_PROGRESS_ID_BYTES];
        random_bytes(id, sizeof id);
        hex_encode(p->id, id, sizeof id);
        p->file.id = p->id;
    }
    struct timespec now = loop_wall_clock();
    p->file.status.started =
        (struct gotime){.sec = now.tv_sec + GO_UNIX_OFFSET, .nsec = (uint32_t)now.tv_nsec};
    outgoing_notify(p);
    return p;
}

struct localapi_file_progress *localapi_file_progress_start(const char *path, int64_t length)
{
    const char *slash = strchr(path, '/');
    if (!slash)
        return NULL;
    const struct localapi_outgoing_file file = {.peer = path,
                                                .peer_len = (size_t)(slash - path),
                                                .name = slash + 1,
                                                .status = {.length = length}};
    return progress_start(&file, 1);
}

static unsigned publish_manifest(struct file_manifest *m, unsigned max)
{
    struct localapi_outgoing_file file;
    unsigned n = 0;
    while (n < max && localapi_file_manifest_take(m, &file)) {
        history_add(&file, NULL);
        n++;
    }
    return n;
}

void localapi_file_progress_manifest(struct file_manifest *m)
{
    if (publish_manifest(m, 1))
        notify_outgoing();
}

struct localapi_file_progress *
localapi_file_progress_part(struct file_manifest *m, const struct localapi_outgoing_file *file)
{
    publish_manifest(m, UINT_MAX);
    return progress_start(file, 0);
}

void localapi_file_progress_post_end(struct file_manifest *m)
{
    if (publish_manifest(m, UINT_MAX))
        notify_outgoing();
}

void localapi_file_progress_sent(struct localapi_file_progress *p, size_t bytes)
{
    if (!p)
        return;
    p->read += (int64_t)bytes;
    uint64_t now = loop_now_ns();
    /* v1.104.7 samples the first body read, reads over a second apart, and EOF. */
    if (bytes && p->last_sample && now - p->last_sample <= FILE_PROGRESS_INTERVAL_NS)
        return;
    p->last_sample = now;
    p->sampled = p->read;
    if (now - p->last_notify >= FILE_PROGRESS_INTERVAL_NS)
        outgoing_notify(p);
}

void localapi_file_progress_finish(struct localapi_file_progress *p, int succeeded)
{
    if (!p)
        return;
    p->file.status.finished = 1;
    p->file.status.succeeded = (uint8_t)succeeded;
    p->file.status.sent = p->sampled;
    history_add(&p->file, NULL);
    p->busy = 0;
    notify_outgoing();
}

void localapi_file_notify_received(void)
{
    localapi_notify(&(struct ipn_notify){.state = -1, .incoming_files = 1});
}

const struct ipn_notify *localapi_file_notify_prepare(const struct ipn_notify *n,
                                                      struct ipn_notify *scratch)
{
    if (n->prefs)
        localapi_taildrop_profile(ipn_current_prefs());
    if (!taildrop_has_files_waiting())
        return n;
    *scratch = *n;
    scratch->files_waiting = 1;
    return scratch;
}

int localapi_file_notify_waiting(struct json_w *w, const char *name, const struct ipn_notify *n)
{
    if (!n->files_waiting)
        return 0;
    json_key(w, name);
    json_obj(w);
    json_obj_end(w);
    return 1;
}

void localapi_file_notify_incoming(struct json_w *w, const char *name, const struct ipn_notify *n)
{
    if (n->incoming_files) {
        json_key(w, name);
        taildrop_write_incoming(w);
    }
}

/* The entry's bytes in a notification, with its comma. */
static size_t notify_size(const struct file_history_entry *entry)
{
    if (!entry->progress)
        return entry->length - entry->prefix + 1u;
    return entry->progress->visible ? encoded_size(&entry->progress->file) + 1 : 0;
}

void localapi_file_notify_outgoing(struct json_w *w, const char *name, const struct ipn_notify *n)
{
    if (!n->outgoing_files)
        return;
    size_t total = 0;
    for (unsigned i = 0; i < localapi_file_count; i++)
        total += notify_size(&localapi_file_history[i]);
    json_key(w, name);
    json_arr(w);
    size_t offset = 0;
    for (unsigned i = 0; i < localapi_file_count; i++) {
        const struct file_history_entry *entry = &localapi_file_history[i];
        /* Over the watcher's budget, leave out the oldest finished entries; live ones stay. */
        if (!entry->progress && total > FILE_HISTORY_NOTIFY_MAX)
            total -= notify_size(entry);
        else if (!entry->progress)
            json_raw(w, localapi_file_history_json + offset + entry->prefix,
                     entry->length - entry->prefix);
        else if (entry->progress->visible)
            outgoing_file(w, &entry->progress->file);
        offset += entry->length;
    }
    json_arr_end(w);
}
