/* Saving prefs without losing what this build does not know: the freshly written
 * Prefs object is merged into the stored one, member by member. Members are copied as
 * the inputs spell them, never re-encoded, so a stored member this build does not know
 * comes back byte for byte. */
#include "base/ascii.h"
#include "prefs/ipn_prefs.h"
#include "prefs/ipn_prefs_internal.h"
#include "proto/json_value.h"
#include <stddef.h>
#include <string.h>

/* The merged object being written. */
struct merge_out {
    char *buf;
    size_t len, cap;
    unsigned depth; /* tabs before each line of pretty output */
    int overflow;
};
/* One validated JSON object. */
struct merge_text {
    const char *start, *end;
};
/* Raw spans of one member of a merge_text. */
struct merge_member {
    const char *key, *value, *end;
    size_t key_len;
};

/* The end of the value or key at p. */
static const char *value_end(const char *p, const char *end)
{
    return p + json_value_end(p, (size_t)(end - p), 0);
}
/* Past whitespace and the separator before a member (',') or a value (':'). */
static const char *skip(const char *p, const char *end, char separator)
{
    while (p < end && (*p == separator || ascii_is_json_space((unsigned char)*p)))
        p++;
    return p;
}
static int next_member(const char **cursor, const char *end, struct merge_member *m)
{
    const char *p = skip(*cursor, end, ',');
    if (p == end || *p == '}')
        return 0;
    m->key = p;
    p = value_end(p, end);
    m->key_len = (size_t)(p - m->key);
    m->value = skip(p, end, ':');
    m->end = *cursor = value_end(m->value, end);
    return 1;
}
/* Finds the member of object spelled with m's key text. */
static int find_member(struct merge_text object, const struct merge_member *m,
                       struct merge_member *found)
{
    const char *cursor = object.start + 1;
    while (next_member(&cursor, object.end, found))
        if (m->key_len == found->key_len && !memcmp(m->key, found->key, m->key_len))
            return 1;
    return 0;
}
static void put(struct merge_out *out, const char *s, size_t n)
{
    if (n > out->cap - out->len) {
        out->overflow = 1;
        return;
    }
    memcpy(out->buf + out->len, s, n);
    out->len += n;
}
static void new_line(struct merge_out *out)
{
    put(out, "\n", 1);
    for (unsigned i = 0; i < out->depth; i++)
        put(out, "\t", 1);
}
/* Writes fresh's members, then old's that fresh lacks and this build does not know. A known
 * object present in both is merged the same way, its fields looked up from index start. */
static void merge_object(struct merge_out *out, struct merge_text old, struct merge_text fresh,
                         size_t start)
{
    int comma = 0, pretty = memchr(fresh.start, '\n', (size_t)(fresh.end - fresh.start)) != NULL;
    put(out, "{", 1);
    out->depth++;
    for (int pass = 0; pass < 2; pass++) {
        struct merge_text from = pass ? old : fresh, other_text = pass ? fresh : old;
        const char *cursor = from.start + 1;
        struct merge_member m, other;
        while (!out->overflow && next_member(&cursor, from.end, &m)) {
            int field = ipn_prefs_lookup(start, m.key + 1, m.key_len - 2);
            int found = find_member(other_text, &m, &other);
            if (pass && (found || field >= 0))
                continue;
            if (comma++)
                put(out, ",", 1);
            if (pretty)
                new_line(out);
            if (field < 0)
                put(out, m.key, (size_t)(m.value - m.key));
            else {
                put(out, m.key, m.key_len);
                put(out, pretty ? ": " : ":", pretty ? 2 : 1);
            }
            if (!pass && found && field >= 0 && ipn_pref_fields[field].type == IPN_T_OBJ &&
                *m.value == '{' && *other.value == '{')
                merge_object(out, (struct merge_text){other.value, other.end},
                             (struct merge_text){m.value, m.end}, (size_t)field + 1);
            else
                put(out, m.value, (size_t)(m.end - m.value));
        }
    }
    out->depth--;
    if (pretty && comma)
        new_line(out);
    put(out, "}", 1);
}
size_t ipn_prefs_preserve(char *dst, size_t cap, const char *saved, size_t n, const char *fresh,
                          size_t m)
{
    struct merge_out out = {.buf = dst, .cap = cap};
    merge_object(&out, (struct merge_text){saved, saved + n}, (struct merge_text){fresh, fresh + m},
                 0);
    return out.overflow ? (size_t)-1 : out.len;
}
