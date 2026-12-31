/* Command-line flags with the syntax and error text of Go's flag package. */
#ifndef SUBSCALE_FLAG_H
#define SUBSCALE_FLAG_H
#include "base/static_check.h"
#include <stddef.h>
#include <stdint.h>

/* What value points to. BOOL, TRUE, BG and SCHEMA take the bool syntax
 * (-name alone means true). TRUE accepts only "true" (cli.notFalseVar); BG
 * reports strconv's error text (cli.bgBoolFlag); CONFLICT is skip, overwrite or
 * rename in any case (cli.onConflict); SCHEMA is an integer or a bool
 * (jsonoutput.SchemaVersion).
 *   int: BOOL, TRUE, BG
 *   const char * (borrows argv): STRING, CONFLICT, SCHEMA
 *   int64_t: INT, DURATION (nanoseconds)
 *   uint64_t: UINT
 *   uint16_t: PORT */
enum flag_type {
    FLAG_BOOL,
    FLAG_TRUE,
    FLAG_BG,
    FLAG_STRING,
    FLAG_CONFLICT,
    FLAG_SCHEMA,
    FLAG_INT,
    FLAG_DURATION,
    FLAG_UINT,
    FLAG_PORT,
    FLAG_FORMAT,
    FLAG_FORMAT_BOOL
};
struct flag {
    const char *name;
    enum flag_type type;
    void *value;
};
/* Check the destination even in a static initializer. The expression is just the tag. */
#define FLAG_DEST_FLAG_BOOL int *
#define FLAG_DEST_FLAG_TRUE int *
#define FLAG_DEST_FLAG_BG int *
#define FLAG_DEST_FLAG_STRING const char **
#define FLAG_DEST_FLAG_CONFLICT const char **
#define FLAG_DEST_FLAG_SCHEMA const char **
#define FLAG_DEST_FLAG_INT int64_t *
#define FLAG_DEST_FLAG_DURATION int64_t *
#define FLAG_DEST_FLAG_UINT uint64_t *
#define FLAG_DEST_FLAG_PORT uint16_t *
#define FLAG_DEST_FLAG_FORMAT const char **
#define FLAG_DEST_FLAG_FORMAT_BOOL const char **
#define FLAG_CHECKED_TYPE(type, dest) \
    ((type) + \
     STATIC_CHECK(_Generic((dest), FLAG_DEST_##type: 1, default: 0), \
                  #dest " has the wrong destination type for " #type))
#define FLAG_ROW(name, type, dest) {name, FLAG_CHECKED_TYPE(type, dest), dest}

enum {
    FLAG_ERROR = -1,
    FLAG_HELP = -2,
    FLAG_MAX = 64, /* flags one set can number */
    FLAG_ERROR_MAX = 1024
};

/* Looks up name[0..len): fills *out and returns its number in [0, FLAG_MAX),
 * or returns -1 when the set has no such flag. */
typedef int flag_find(void *ctx, const char *name, size_t len, struct flag *out);
/* Optional Value.Set rules can normalize *value or return an error in detail. */
typedef const char *flag_validate(const char *name, size_t len, const char **value, char *detail,
                                  size_t cap);
struct flag_set {
    flag_find *find;
    void *ctx;
    int once;                   /* reject a flag given twice, as the CLI's onceFlagValue does */
    uint64_t given;             /* out: bit n is set when flag number n was given */
    char error[FLAG_ERROR_MAX]; /* out: Go's error line, without newline */
};
/* Parses argv[0..argc) like flag.FlagSet.Parse: -name, --name, -name=value,
 * and -name value for non-bool flags. Stops at the first non-flag argument or
 * after "--" and returns the index of the first remaining argument. An
 * undefined -h or -help returns FLAG_HELP. Any other error fills s->error and
 * returns FLAG_ERROR; printing it and the usage is the caller's job. */
int flag_parse(struct flag_set *s, int argc, char **argv);
#ifndef UTS_OMIT_COMPLETION
/* Like flag_parse, retaining earlier flags and applying additional Value.Set validation. */
int flag_parse_more(struct flag_set *s, int argc, char **argv, flag_validate *validate);
#endif
/* A flag_find over a plain array of flags; ctx is a struct flag_table. */
struct flag_table {
    const struct flag *flags;
    size_t n;
};
int flag_table_find(void *table, const char *name, size_t len, struct flag *out);
/* True for the types that take the bool syntax. */
int flag_is_bool(enum flag_type type);
/* strconv.ParseBool: 0 with *v set, or -1 with *v unchanged. */
int flag_parse_bool(const char *s, int *v);
#endif
