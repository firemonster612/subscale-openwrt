/* Go flag package parsing (flag.FlagSet.parseOne) over a caller-supplied flag lookup. */
#include "base/flag.h"
#include "base/flag_duration.h"
#include "base/flag_integer.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/parse.h"
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

int flag_parse_bool(const char *s, int *v)
{
    static const char *const yes[] = {"1", "t", "T", "TRUE", "true", "True"};
    static const char *const no[] = {"0", "f", "F", "FALSE", "false", "False"};
    for (unsigned i = 0; i < 6; i++) {
        if (!strcmp(s, yes[i])) {
            *v = 1;
            return 0;
        }
        if (!strcmp(s, no[i])) {
            *v = 0;
            return 0;
        }
    }
    return -1;
}
int flag_is_bool(enum flag_type type)
{
    return type == FLAG_BOOL || type == FLAG_TRUE || type == FLAG_BG || type == FLAG_SCHEMA ||
        type == FLAG_FORMAT_BOOL;
}

/* Stores v; returns NULL or the error text Go's Value.Set gives. */
static const char *set_value(const struct flag *f, const char *v, char *detail, size_t cap)
{
    int b;
    int64_t i;
    uint64_t u;
    switch (f->type) {
    case FLAG_BOOL:
    case FLAG_BG:
        if (flag_parse_bool(v, &b)) {
            if (f->type == FLAG_BOOL)
                return "parse error";
            size_t n = fmt_copy(detail, cap, "strconv.ParseBool: parsing ");
            if (n < cap)
                n += flag_quote(detail + n, cap - n, v);
            if (n < cap)
                fmt_copy(detail + n, cap - n, ": invalid syntax");
            return detail;
        }
        *(int *)f->value = b;
        return NULL;
    case FLAG_FORMAT_BOOL: {
        if (flag_parse_bool(v, &b))
            return "parse error";
        const char **format = f->value;
        int json = *format && (!strcmp(*format, "json") || !strcmp(*format, "json-line"));
        if (b != json)
            *format = b ? "json" : "";
        return NULL;
    }
    case FLAG_TRUE:
        if (strcmp(v, "true") != 0)
            return "unsupported value; only 'true' is allowed";
        *(int *)f->value = 1;
        return NULL;
    case FLAG_CONFLICT:
        if (*v && strcasecmp(v, "skip") != 0 && strcasecmp(v, "overwrite") != 0 &&
            strcasecmp(v, "rename") != 0) {
            fmt(detail, cap, "\"%s\" is not one of (skip|overwrite|rename)", v);
            return detail;
        }
        *(const char **)f->value = v;
        return NULL;
    case FLAG_SCHEMA:
        if (flag_integer_parse_i64(v, &i) && flag_parse_bool(v, &b))
            return "parse error";
        *(const char **)f->value = v;
        return NULL;
    case FLAG_FORMAT:
    case FLAG_STRING:
        *(const char **)f->value = v;
        return NULL;
    case FLAG_INT:
        return flag_integer_parse_i64(v, f->value);
    case FLAG_UINT:
        return flag_integer_parse_u64(v, f->value);
    case FLAG_DURATION:
        return flag_duration_parse(v, f->value) ? "parse error" : NULL;
    case FLAG_PORT:
        if (!*v)
            return "can't be the empty string";
        if (strchr(v, ':'))
            return "expecting just a port number, without a colon";
        if (parse_u64(v, strlen(v), 10, &u))
            return "not a valid number";
        if (u > 65535)
            return "out of range for port number";
        *(uint16_t *)f->value = (uint16_t)u;
        return NULL;
    default:
        return "parse error";
    }
}

static int fail(struct flag_set *s, const char *f, ...)
{
    va_list ap;
    va_start(ap, f);
    vfmt(s->error, sizeof s->error, f, ap);
    va_end(ap);
    return FLAG_ERROR;
}

struct flag_input {
    const char *name, *value;
    int len;
};

/* flag.FlagSet.parseOne's errors name the flag as typed, which is its name. */
static int set_flag(struct flag_set *s, const struct flag *f, int k, const struct flag_input *input,
                    flag_validate *validate)
{
    const char *name = input->name, *value = input->value;
    int len = input->len;
    char detail[512];
    const char *reason;
    if (s->once && (s->given >> k & 1))
        reason = "flag provided multiple times";
    else {
        const char *text = value ? value : "true";
        reason = validate ? validate(name, (size_t)len, &text, detail, sizeof detail) : NULL;
        if (!reason)
            reason = set_value(f, text, detail, sizeof detail);
    }
    s->given |= UINT64_C(1) << k;
    if (!reason)
        return 0;
    if (!value)
        return fail(s, "invalid boolean flag %.*s: %s", len, name, reason);
    char quoted[FLAG_ERROR_MAX];
    flag_quote(quoted, sizeof quoted, value);
    if (!flag_is_bool(f->type))
        return fail(s, "invalid value %s for flag -%.*s: %s", quoted, len, name, reason);
    return fail(s, "invalid boolean value %s for -%.*s: %s", quoted, len, name, reason);
}

static int parse(struct flag_set *s, int argc, char **argv, flag_validate *validate)
{
    int i = 0;
    while (i < argc) {
        const char *arg = argv[i];
        if (strlen(arg) < 2 || arg[0] != '-')
            break;
        if (!strcmp(arg, "--"))
            return i + 1;
        const char *name = arg + 1 + (arg[1] == '-');
        if (!*name || *name == '-' || *name == '=')
            return fail(s, "bad flag syntax: %s", arg);
        i++;
        const char *eq = strchr(name + 1, '='), *value = eq ? eq + 1 : NULL;
        int len = (int)(eq ? (size_t)(eq - name) : strlen(name));
        struct flag f;
        int k = s->find(s->ctx, name, (size_t)len, &f);
        if (k < 0) {
            if ((len == 1 && *name == 'h') || (len == 4 && !memcmp(name, LIT("help"))))
                return FLAG_HELP;
            return fail(s, "flag provided but not defined: -%.*s", len, name);
        }
        if (!value && !flag_is_bool(f.type)) {
            if (i == argc)
                return fail(s, "flag needs an argument: -%.*s", len, name);
            value = argv[i++];
        }
        const struct flag_input input = {.name = name, .value = value, .len = len};
        if (set_flag(s, &f, k, &input, validate))
            return FLAG_ERROR;
    }
    return i;
}

int flag_parse(struct flag_set *s, int argc, char **argv)
{
    s->given = 0;
    return parse(s, argc, argv, NULL);
}

#ifndef UTS_OMIT_COMPLETION
int flag_parse_more(struct flag_set *s, int argc, char **argv, flag_validate *validate)
{
    return parse(s, argc, argv, validate);
}
#endif

int flag_table_find(void *table, const char *name, size_t len, struct flag *out)
{
    const struct flag_table *t = table;
    for (size_t k = 0; k < t->n; k++)
        if (strlen(t->flags[k].name) == len && !memcmp(t->flags[k].name, name, len)) {
            *out = t->flags[k];
            return (int)k;
        }
    return -1;
}
