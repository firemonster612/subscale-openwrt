/* File and mem: state stores, held in one bounded arena. */
#define _GNU_SOURCE
#include "base/atomic_file.h"
#include "base/base64.h"
#include "base/bytes.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/fs.h"
#include "base/go_errno.h"
#include "base/lit.h"
#include "base/log.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "proto/json.h"
#include "proto/json_write.h"
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* Keys, decoded values and four bytes of length per entry share one arena.
 * There is no independent entry/profile count limit. */
enum {
    KEY_MAX = 64,
    ARENA = IPN_STATE_MAX
};
/* The store: count entries in the first used bytes of arena, each a 4-byte length, the
 * NUL-terminated key, the value and a NUL. scratch holds the file's base64 while it is
 * opened and the arena as it was while a write commits. path is empty for a memory store,
 * and open_error says why the state file could not be opened, in store.New's words, empty
 * while healthy. */
static struct {
    size_t count, used;
    char path[IPN_STATE_PATH_CAP];
    char open_error[512];
    char arena[ARENA];
    char scratch[ARENA * 4 / 3 + 4];
    uint8_t ephemeral, full_logged;
} ipn_store;

/* No entry, from find and next_entry. */
#define NO_ENTRY SIZE_MAX

static const char *entry_key(size_t off)
{
    return ipn_store.arena + off + 4;
}
static size_t value_len(size_t off)
{
    return be32((const uint8_t *)ipn_store.arena + off);
}
static size_t value_offset(size_t off)
{
    return off + 4 + strlen(entry_key(off)) + 1;
}
static size_t entry_size(size_t off)
{
    return value_offset(off) - off + value_len(off) + 1;
}
static size_t find(const char *key)
{
    for (size_t off = 0; off < ipn_store.used; off += entry_size(off))
        if (!strcmp(entry_key(off), key))
            return off;
    return NO_ENTRY;
}

static void remove_at(size_t off)
{
    size_t len = entry_size(off);
    memmove(ipn_store.arena + off, ipn_store.arena + off + len, ipn_store.used - off - len);
    ipn_store.used -= len;
    ipn_store.count--;
}

/* Where a new entry for key puts its value, at the arena's end. */
static char *new_value(const char *key)
{
    return ipn_store.arena + ipn_store.used + 4 + strlen(key) + 1;
}
/* Ends the arena with an entry for key whose len-byte value is already at new_value(key). */
static void append_entry(const char *key, size_t len)
{
    char *entry = ipn_store.arena + ipn_store.used;
    size_t prefix = 4 + strlen(key) + 1;
    put_be32((uint8_t *)entry, (uint32_t)len);
    memcpy(entry + 4, key, prefix - 4);
    entry[prefix + len] = 0;
    ipn_store.used += prefix + len + 1;
    ipn_store.count++;
}

/* What json.Unmarshal would reject in a well-formed file, the first only. */
enum load_problem {
    LOAD_OK,
    LOAD_TOP_KIND,   /* the document is not an object or null */
    LOAD_VALUE_KIND, /* a value is not base64 text or null */
    LOAD_LIMIT       /* a key or value past this store's bounds */
};
struct load {
    char key[KEY_MAX];
    unsigned depth; /* open containers, the top-level object included */
    enum load_problem problem;
    const char *kind; /* the rejected value's JSON kind */
};
static const char *kind_name(enum json_tok t)
{
    switch (t) {
    case JSON_OBJ:
        return "object";
    case JSON_ARR:
        return "array";
    case JSON_STR:
        return "string";
    case JSON_NUM:
        return "number";
    default:
        return "bool";
    }
}
static void reject(struct load *l, enum load_problem problem, enum json_tok t)
{
    l->problem = problem;
    l->kind = kind_name(t);
}
static void load_value(struct load *l, const char *s, size_t n, int truncated)
{
    size_t len, room = ARENA - ipn_store.used, prefix = 4 + strlen(l->key) + 1;
    if (truncated || prefix + 1 + n / 4 * 3 > room) {
        l->problem = LOAD_LIMIT;
        return;
    }
    if (base64_decode((uint8_t *)new_value(l->key), room - prefix - 1, s, n, &len)) {
        reject(l, LOAD_VALUE_KIND, JSON_STR);
        return;
    }
    append_entry(l->key, len);
}
/* Never aborts: the parser must see the whole file, as Go checks its syntax first. */
static int load_cb(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct load *l = ctx;
    unsigned depth = l->depth;
    if (t == JSON_OBJ_END || t == JSON_ARR_END) {
        l->depth--;
        return 0;
    }
    if (t == JSON_OBJ || t == JSON_ARR)
        l->depth++;
    if (l->problem || depth > 1)
        return 0;
    if (!depth) {
        if (t != JSON_OBJ && t != JSON_NULL)
            reject(l, LOAD_TOP_KIND, t);
    } else if (t == JSON_KEY) {
        if (truncated || n >= KEY_MAX || memchr(s, 0, n)) {
            l->problem = LOAD_LIMIT;
            return 0;
        }
        memcpy(l->key, s, n);
        l->key[n] = 0;
        size_t old = find(l->key); /* Go keeps the last duplicate */
        if (old != NO_ENTRY)
            remove_at(old);
    } else if (t == JSON_STR)
        load_value(l, s, n, truncated);
    else if (t != JSON_NULL)
        reject(l, LOAD_VALUE_KIND, t);
    return 0;
}

/* Buffered writes so a save is a handful of syscalls. */
struct out {
    int fd, error;
    size_t n;
    char buf[1024];
};
static void out_flush(struct out *o)
{
    if (o->n && write_all(o->fd, o->buf, o->n))
        o->error = 1;
    o->n = 0;
}
static void out_put(struct out *o, const char *s, size_t n)
{
    while (n) {
        if (o->n == sizeof o->buf)
            out_flush(o);
        size_t take = sizeof o->buf - o->n < n ? sizeof o->buf - o->n : n;
        memcpy(o->buf + o->n, s, take);
        o->n += take;
        s += take;
        n -= take;
    }
}

/* The entry whose key sorts next after previous's, or first for NO_ENTRY. */
static size_t next_entry(size_t previous)
{
    size_t next = NO_ENTRY;
    for (size_t off = 0; off < ipn_store.used; off += entry_size(off))
        if ((previous == NO_ENTRY || strcmp(entry_key(off), entry_key(previous)) > 0) &&
            (next == NO_ENTRY || strcmp(entry_key(off), entry_key(next)) < 0))
            next = off;
    return next;
}

/* json.MarshalIndent(map[StateKey][]byte, "", "  "): sorted keys, base64 values. */
static int save(void)
{
    if (!*ipn_store.path)
        return 0;
    char tmp[sizeof ipn_store.path + sizeof ".tmp" - 1];
    fmt(tmp, sizeof tmp, "%s.tmp", ipn_store.path);
    struct atomic_file file;
    int fd =
        atomic_file_begin(&file, AT_FDCWD, ipn_store.path, tmp, 0600, ATOMIC_FILE_REMOVE_STALE);
    if (fd < 0)
        return -1;
    struct out o = {.fd = fd};
    size_t entry = NO_ENTRY;
    out_put(&o, ipn_store.count ? "{\n" : "{}", 2);
    for (size_t i = 0; i < ipn_store.count; i++) {
        entry = next_entry(entry);
        char quoted[KEY_MAX * 6 + 2];
        struct json_w w;
        json_w_init(&w, quoted, sizeof quoted);
        json_str(&w, entry_key(entry), strlen(entry_key(entry)));
        out_put(&o, "  ", 2);
        out_put(&o, quoted, w.len);
        out_put(&o, ": \"", 3);
        const uint8_t *v = (const uint8_t *)ipn_store.arena + value_offset(entry);
        for (size_t off = 0, len = value_len(entry); off < len; off += 768) {
            char b64[1025];
            base64_encode(b64, v + off, len - off < 768 ? len - off : 768);
            out_put(&o, b64, strlen(b64));
        }
        out_put(&o, i + 1 < ipn_store.count ? "\",\n" : "\"\n}", 3);
    }
    out_flush(&o);
    if (o.error) {
        atomic_file_abort(&file);
        return -1;
    }
    return atomic_file_commit(&file);
}

/* store.New reads and parses the file to migrate it before NewFileStore opens it. */
static const char migrate_failed[] =
    "failed to migrate existing TPM-sealed state file to plaintext format: ";

/* An os.ReadFile error from store.New's migration step; returns -1. */
static int migrate_os_error(const char *op)
{
    fmt(ipn_store.open_error, sizeof ipn_store.open_error, "%s%s %s: %s", migrate_failed, op,
        ipn_store.path, go_errno_text(errno));
    return -1;
}

/* Reports why the state file cannot be parsed, as store.New would. */
static void parse_error(const struct json_parser *p, const struct load *l)
{
    if (!p->error && l->problem == LOAD_VALUE_KIND) {
        fmt(ipn_store.open_error, sizeof ipn_store.open_error,
            "json: cannot unmarshal %s into Go struct field .%s of type []uint8", l->kind, l->key);
        return;
    }
    if (!p->error && l->problem == LOAD_LIMIT) {
        fmt(ipn_store.open_error, sizeof ipn_store.open_error,
            "state file %s does not fit this build's store", ipn_store.path);
        return;
    }
    char quoted[IPN_STATE_PATH_CAP + 8], why[96];
    flag_quote(quoted, sizeof quoted, ipn_store.path);
    if (p->error)
        json_go_error(p, why, sizeof why);
    else
        fmt(why, sizeof why,
            "json: cannot unmarshal %s into Go value of type map[string]interface {}", l->kind);
    fmt(ipn_store.open_error, sizeof ipn_store.open_error, "%sfailed to unmarshal %s: %s",
        migrate_failed, quoted, why);
}

/* Loads the open state file; 0, or -1 with ipn_store.open_error set. */
static int load_file(int fd)
{
    struct json_parser p;
    struct load l = {0};
    uint8_t buf[4096];
    ssize_t n;
    json_init(&p, ipn_store.scratch, sizeof ipn_store.scratch, load_cb, &l);
    while ((n = read(fd, buf, sizeof buf)) > 0 || (n < 0 && errno == EINTR))
        if (n > 0 && json_feed(&p, buf, (size_t)n) < 0)
            break;
    if (n < 0)
        migrate_os_error("read");
    close(fd);
    if (n < 0)
        return -1;
    if (json_feed(&p, NULL, 0) == JSON_DONE && !l.problem)
        return 0;
    parse_error(&p, &l);
    return -1;
}

/* NewFileStore's paths.MkStateDir of the state file's directory, on every open. */
static int make_state_dir(void)
{
    char dir[sizeof ipn_store.path];
    size_t failed, len = ipn_path_dir_len(ipn_store.path);
    fmt(dir, sizeof dir, "%.*s", (int)len, ipn_store.path);
    int rc = len ? fs_make_state_dir(dir, &failed) : 0;
    if (!rc)
        return 0;
    fmt(ipn_store.open_error, sizeof ipn_store.open_error, "creating state directory: %s %.*s: %s",
        rc == -1 ? "mkdir" : "chmod", (int)(rc == -1 ? failed : len), dir, go_errno_text(errno));
    return -1;
}

/* A new file store writes {} first, to prove the path is writable. */
static int create_file(void)
{
    if (!save())
        return 0;
    fmt(ipn_store.open_error, sizeof ipn_store.open_error, "open %s.tmp: %s", ipn_store.path,
        go_errno_text(errno));
    return -1;
}

static int open_file(void)
{
    if (make_state_dir())
        return -1;
    int fd = open(ipn_store.path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0)
        return load_file(fd);
    if (errno == ENOENT)
        return create_file();
    return migrate_os_error("open");
}

int ipn_store_open(const char *state_path)
{
    ipn_store.count = ipn_store.used = ipn_store.full_logged = 0;
    ipn_store.path[0] = ipn_store.open_error[0] = 0;
    /* mem.New ignores the entire suffix and starts with an empty store. */
    ipn_store.ephemeral = strncmp(state_path, LIT("mem:")) == 0;
    if (ipn_store.ephemeral)
        return 0;
    if (fmt_copy(ipn_store.path, sizeof ipn_store.path, state_path) >= sizeof ipn_store.path)
        fmt(ipn_store.open_error, sizeof ipn_store.open_error, "state path too long: %s",
            state_path);
    else if (!open_file())
        return 0;
    ipn_store.count = ipn_store.used = 0;
    ipn_store.path[0] = 0;
    return -1;
}

int ipn_store_ephemeral(void)
{
    return ipn_store.ephemeral;
}

const char *ipn_store_error(void)
{
    return ipn_store.open_error[0] ? ipn_store.open_error : NULL;
}

const char *ipn_store_get(const char *key, size_t *len)
{
    size_t at = find(key);
    if (at == NO_ENTRY)
        return NULL;
    if (len)
        *len = value_len(at);
    return ipn_store.arena + value_offset(at);
}

/* Whether w changes the store, where at is its key's entry. */
static int write_changes(const struct ipn_store_write *w, size_t at)
{
    if (at == NO_ENTRY)
        return w->value != NULL;
    return !w->value || value_len(at) != w->len ||
        memcmp(ipn_store.arena + value_offset(at), w->value, w->len) != 0;
}

static int store_full(const char *key)
{
    if (!ipn_store.full_logged) {
        log_printf("ipn: state file full writing %s", key);
        ipn_store.full_logged = 1;
    }
    return -1;
}

struct store_json {
    void (*encode)(struct json_w *, const void *);
    const void *ctx;
};

/* The optional JSON writer runs first, while scratch holds this entry at its old offset. */
static int apply(const struct ipn_store_write *w, size_t at, const struct store_json *json)
{
    size_t freed = at != NO_ENTRY ? entry_size(at) : 0;
    size_t room = ARENA - ipn_store.used + freed, key_len = strlen(w->key);
    size_t overhead = 4 + key_len + 2;
    if (key_len >= KEY_MAX || ((w->value || json) && (overhead > room || w->len > room - overhead)))
        return store_full(w->key);
    if (at != NO_ENTRY)
        remove_at(at);
    if (json) {
        struct json_w out;
        json_w_init(&out, new_value(w->key), room - overhead);
        json->encode(&out, json->ctx);
        if (out.overflow)
            return store_full(w->key);
        append_entry(w->key, out.len);
        return !freed || freed != overhead + out.len ||
            memcmp(ipn_store.scratch + at + overhead - 1, out.buf, out.len) != 0;
    }
    if (w->value) {
        memcpy(new_value(w->key), w->value, w->len);
        append_entry(w->key, w->len);
    }
    return 1;
}

static int save_with_log(void)
{
    if (!save())
        return 0;
    log_printf("ipn: writing state file %s: %s", ipn_store.path, go_errno_text(errno));
    return -1;
}

static int put_batch(const struct ipn_store_write *writes, size_t n, const struct store_json *json)
{
    size_t previous_used = ipn_store.used, previous_count = ipn_store.count;
    int changed = 0, checkpoint = 0;
    for (size_t i = 0; i < n; i++) {
        size_t at = find(writes[i].key);
        if (!json && !write_changes(&writes[i], at))
            continue;
        /* Rollback needs the arena as it was, unless nothing can fail once a lone write to a
         * memory store applies. */
        if (!checkpoint && (json || *ipn_store.path || n > 1)) {
            memcpy(ipn_store.scratch, ipn_store.arena, ipn_store.used);
            checkpoint = 1;
        }
        int result = apply(&writes[i], at, json);
        if (result < 0)
            goto rollback;
        changed |= result;
        json = NULL;
    }
    if (!changed || !save_with_log())
        return 0;
rollback:
    if (checkpoint) {
        memcpy(ipn_store.arena, ipn_store.scratch, previous_used);
        ipn_store.used = previous_used;
        ipn_store.count = previous_count;
    }
    return -1;
}

int ipn_store_put_batch(const struct ipn_store_write *writes, size_t n)
{
    return put_batch(writes, n, NULL);
}

int ipn_store_put_json(const struct ipn_store_write *writes, size_t n,
                       void (*encode)(struct json_w *, const void *), const void *ctx)
{
    return put_batch(writes, n, &(struct store_json){encode, ctx});
}

int ipn_store_put(const char *key, const char *value, size_t len)
{
    return ipn_store_put_batch(&(struct ipn_store_write){key, value, len}, 1);
}

#ifndef UTS_OMIT_DEBUG
void ipn_store_put_cached(const char *key, const char *value, size_t len)
{
    const struct ipn_store_write w = {key, value, len};
    size_t at = find(key);
    if (write_changes(&w, at) && apply(&w, at, NULL) > 0)
        (void)save_with_log();
}
#endif
