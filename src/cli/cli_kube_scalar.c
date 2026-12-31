/* Resolve scalars as go-yaml v2 does before converting the document to JSON. */
#include "cli/cli_kube_scalar.h"
#include "base/ascii.h"
#include "base/base64.h"
#include "base/calendar.h"
#include "base/parse.h"
#include "cli/cli_kube_number.h"
#include "cli/cli_kube_yaml.h"
#include <math.h>
#include <stdint.h>
#include <string.h>
#include <yaml.h>

static unsigned digits(const char **text, unsigned max)
{
    unsigned n = 0;
    while (max-- && ascii_is_digit((unsigned char)**text))
        n = 10 * n + (unsigned)(*(*text)++ - '0');
    return n;
}

static int two_field(const char **text, unsigned min, unsigned max)
{
    const char *start = *text;
    unsigned n = digits(text, 2);
    return *text > start && n >= min && n <= max;
}

static int take(const char **text, char expected)
{
    if (**text != expected)
        return 0;
    ++*text;
    return 1;
}

/* v2 leaves timestamps as strings but still checks the tag and quotes them on output. */
static int timestamp(const char *p, size_t length)
{
    if (length < 8)
        return 0;
    const char *start = p;
    unsigned year = digits(&p, 4);
    if (p - start != 4 || !take(&p, '-'))
        return 0;
    start = p;
    unsigned month = digits(&p, 2);
    if (p == start || month < 1 || month > 12 || !take(&p, '-') ||
        !two_field(&p, 1, calendar_month_days(year, month)))
        return 0;
    if (!*p)
        return 1;
    char sep = *p++;
    if ((sep != 'T' && sep != 't' && sep != ' ') || !two_field(&p, 0, 23) || !take(&p, ':') ||
        !two_field(&p, 0, 59) || !take(&p, ':') || !two_field(&p, 0, 59))
        return 0;
    if (*p == '.' || *p == ',') {
        start = ++p;
        while (ascii_is_digit((unsigned char)*p))
            ++p;
        if (p == start)
            return 0;
    }
    if (sep == ' ')
        return !*p;
    if (*p == 'Z')
        return !p[1];
    if (*p != '+' && *p != '-')
        return 0;
    start = ++p;
    return two_field(&p, 0, 24) && p - start == 2 && take(&p, ':') && two_field(&p, 0, 60) &&
        p - start == 5 && !*p;
}

static struct kube_scalar integer(const char *p, size_t length)
{
    int negative = *p == '-';
    int sign = negative || *p == '+';
    const char *end = p + length;
    p += sign;
    unsigned base = 10;
    if (*p == '0' && p + 1 < end) {
        char prefix = ascii_to_lower(p[1]);
        base = 8;
        if (prefix == 'x')
            base = 16;
        else if (prefix == 'b')
            base = 2;
        if (prefix == 'x' || prefix == 'b' || prefix == 'o')
            p += 2;
    }
    uint64_t value;
    if (parse_u64(p, (size_t)(end - p), base, &value))
        return (struct kube_scalar){.type = KUBE_STR};
    if (negative && value == (uint64_t)INT64_MAX + 1)
        return (struct kube_scalar){.type = KUBE_INT, .integer = INT64_MIN};
    if (value <= INT64_MAX)
        return (struct kube_scalar){.type = KUBE_INT,
                                    .integer = negative ? -(int64_t)value : (int64_t)value};
    if (!sign)
        return (struct kube_scalar){.type = KUBE_UINT, .unsigned_integer = value};
    return (struct kube_scalar){.type = KUBE_STR};
}

static const char *skip_digits(const char *p)
{
    while (ascii_is_digit((unsigned char)*p))
        ++p;
    return p;
}

static int decimal_float(const char *p)
{
    if (*p == '+' || *p == '-')
        ++p;
    const char *start = p;
    p = skip_digits(p);
    int any = p != start;
    if (*p == '.') {
        start = ++p;
        p = skip_digits(p);
        any |= p != start;
    }
    if (*p == 'e' || *p == 'E') {
        ++p;
        if (*p == '+' || *p == '-')
            ++p;
        start = p;
        p = skip_digits(p);
        any &= p != start;
    }
    return any && !*p;
}

static struct kube_scalar numeric(const char *text, size_t length)
{
    const char *p = text;
    char local[128];
    char *clean = NULL;
    size_t mapped = 0;
    if (memchr(text, '_', length)) {
        if (length >= sizeof local)
            mapped = length + 1;
        clean = mapped ? cli_kube_yaml_buffer(mapped) : local;
        if (!clean)
            return (struct kube_scalar){.type = KUBE_INVALID};
        size_t n = 0;
        for (size_t i = 0; i < length; i++) {
            if (text[i] != '_') {
                clean[n++] = text[i];
                continue;
            }
            /* The leading-dot path uses strconv.ParseFloat without stripping underscores. */
            if (*text == '.' &&
                (!i || !ascii_is_digit((unsigned char)text[i - 1]) ||
                 !ascii_is_digit((unsigned char)text[i + 1]))) {
                cli_kube_yaml_release(clean, mapped);
                return (struct kube_scalar){.type = KUBE_STR};
            }
        }
        clean[n] = 0;
        p = clean;
        length = n;
    }
    struct kube_scalar value = {.type = KUBE_STR};
    if (*text != '.')
        value = integer(p, length);
    if (value.type == KUBE_STR && decimal_float(p)) {
        double number = cli_kube_number_parse(p);
        if (isfinite(number))
            value = (struct kube_scalar){.type = KUBE_FLOAT, .number = number};
    }
    cli_kube_yaml_release(clean, mapped);
    return value;
}

static struct kube_scalar implicit(const char *text, size_t length, int dates)
{
    static const struct {
        const char *text;
        enum kube_scalar_type type;
    } words[] = {
        {"", KUBE_NULL},     {"~", KUBE_NULL},      {"null", KUBE_NULL},   {"Null", KUBE_NULL},
        {"NULL", KUBE_NULL}, {"y", KUBE_TRUE},      {"Y", KUBE_TRUE},      {"yes", KUBE_TRUE},
        {"Yes", KUBE_TRUE},  {"YES", KUBE_TRUE},    {"true", KUBE_TRUE},   {"True", KUBE_TRUE},
        {"TRUE", KUBE_TRUE}, {"on", KUBE_TRUE},     {"On", KUBE_TRUE},     {"ON", KUBE_TRUE},
        {"n", KUBE_FALSE},   {"N", KUBE_FALSE},     {"no", KUBE_FALSE},    {"No", KUBE_FALSE},
        {"NO", KUBE_FALSE},  {"false", KUBE_FALSE}, {"False", KUBE_FALSE}, {"FALSE", KUBE_FALSE},
        {"off", KUBE_FALSE}, {"Off", KUBE_FALSE},   {"OFF", KUBE_FALSE},
    };
    if (length <= 5)
        for (size_t i = 0; i < sizeof words / sizeof *words; i++)
            if (!strcmp(text, words[i].text))
                return (struct kube_scalar){.type = words[i].type};
    const char *p = text + (*text == '+' || *text == '-');
    if (!strcmp(p, ".inf") || !strcmp(p, ".Inf") || !strcmp(p, ".INF"))
        return (struct kube_scalar){.type = KUBE_FLOAT,
                                    .number = *text == '-' ? -INFINITY : INFINITY};
    if (!strcmp(text, ".nan") || !strcmp(text, ".NaN") || !strcmp(text, ".NAN"))
        return (struct kube_scalar){.type = KUBE_FLOAT, .number = NAN};
    if (dates && timestamp(text, length))
        return (struct kube_scalar){.type = KUBE_TIMESTAMP};
    if (ascii_is_digit((unsigned char)*text) || *text == '-' || *text == '+' || *text == '.')
        return numeric(text, length);
    return (struct kube_scalar){.type = KUBE_STR};
}

struct kube_scalar cli_kube_scalar_resolve(const char *text, size_t length, const char *tag)
{
    int embedded_nul = memchr(text, 0, length) != NULL;
    if (!tag)
        return embedded_nul ? (struct kube_scalar){.type = KUBE_STR} : implicit(text, length, 1);
    if (!strcmp(tag, "tag:yaml.org,2002:binary"))
        return (struct kube_scalar){.type = KUBE_BINARY};
    if (!strcmp(tag, YAML_TIMESTAMP_TAG))
        return (struct kube_scalar){.type =
                                        timestamp(text, length) ? KUBE_TIMESTAMP : KUBE_INVALID};
    if (strcmp(tag, YAML_NULL_TAG) != 0 && strcmp(tag, YAML_BOOL_TAG) != 0 &&
        strcmp(tag, YAML_INT_TAG) != 0 && strcmp(tag, YAML_FLOAT_TAG) != 0)
        return (struct kube_scalar){.type = KUBE_STR};
    if (embedded_nul)
        return (struct kube_scalar){.type = KUBE_INVALID};
    struct kube_scalar value = implicit(text, length, 0);
    if ((value.type == KUBE_NULL && !strcmp(tag, YAML_NULL_TAG)) ||
        ((value.type == KUBE_TRUE || value.type == KUBE_FALSE) && !strcmp(tag, YAML_BOOL_TAG)) ||
        ((value.type == KUBE_INT || value.type == KUBE_UINT) && !strcmp(tag, YAML_INT_TAG)) ||
        (value.type == KUBE_FLOAT && !strcmp(tag, YAML_FLOAT_TAG)))
        return value;
    if (value.type == KUBE_INT && !strcmp(tag, YAML_FLOAT_TAG))
        return (struct kube_scalar){.type = KUBE_FLOAT, .number = (double)value.integer};
    return (struct kube_scalar){.type = KUBE_INVALID};
}

struct kube_scalar cli_kube_scalar_of(const yaml_node_t *node)
{
    const char *tag = (const char *)node->tag;
    if (!strcmp(tag, YAML_STR_TAG) && node->data.scalar.style == YAML_PLAIN_SCALAR_STYLE)
        tag = NULL;
    return cli_kube_scalar_resolve((const char *)node->data.scalar.value, node->data.scalar.length,
                                   tag);
}

size_t cli_kube_scalar_binary(const yaml_node_t *node, unsigned char *out)
{
    struct base64_stream s;
    const char *text = (const char *)node->data.scalar.value;
    size_t length = node->data.scalar.length;
    base64_stream_init(&s, out, length);
    for (size_t i = 0; i < length && !s.bad; i++) {
        if (text[i] != '\n' && text[i] != '\r')
            base64_stream_feed(&s, text + i, 1);
    }
    return base64_stream_finish(&s) ? SIZE_MAX : s.len;
}
