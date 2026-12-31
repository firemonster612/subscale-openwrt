/* Write the JSON-compatible value of a YAML scalar, with go-yaml v2's scalar styles. */
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/utf8.h"
#include "cli/cli_kube_number.h"
#include "cli/cli_kube_scalar.h"
#include "cli/cli_kube_yaml.h"
#include <math.h>
#include <stdint.h>
#include <string.h>
#include <yaml.h>

/* A JSON conversion failure may belong to an overwritten YAML value. Mark it
 * until the final walk, when we know whether that value survived the merges. */
static const yaml_char_t invalid_json[] = "tag:subscale.invalid,json";

static const char *skip_digits(const char *p)
{
    while (ascii_is_digit((unsigned char)*p) || *p == '_')
        ++p;
    return p;
}

static int base60(const char *p)
{
    if (*p == '+' || *p == '-')
        ++p;
    if (!ascii_is_digit((unsigned char)*p))
        return 0;
    p = skip_digits(p);
    if (*p != ':')
        return 0;
    do {
        ++p;
        if (*p >= '0' && *p <= '5' && ascii_is_digit((unsigned char)p[1]))
            ++p;
        if (!ascii_is_digit((unsigned char)*p++))
            return 0;
    } while (*p == ':');
    return *p == '.' ? !*skip_digits(p + 1) : !*p;
}

static int write_scalar(yaml_document_t *doc, const char *text, size_t length,
                        yaml_scalar_style_t style, const yaml_char_t *tag)
{
    return yaml_document_add_scalar(doc, tag, (const yaml_char_t *)text, (int)length, style);
}

static int write_string(yaml_document_t *doc, const char *text, size_t length)
{
    yaml_scalar_style_t style = YAML_PLAIN_SCALAR_STYLE;
    if (memchr(text, '\n', length))
        style = YAML_LITERAL_SCALAR_STYLE;
    else if (cli_kube_scalar_resolve(text, length, NULL).type != KUBE_STR ||
             (!memchr(text, 0, length) && base60(text)))
        style = YAML_DOUBLE_QUOTED_SCALAR_STYLE;
    return write_scalar(doc, text, length, style, NULL);
}

int cli_kube_scalar_string(yaml_document_t *doc, const char *text)
{
    return write_string(doc, text, strlen(text));
}

static int write_binary(yaml_document_t *doc, const yaml_node_t *node)
{
    size_t cap = node->data.scalar.length + 1;
    unsigned char local[512];
    size_t mapped = cap * 4 > sizeof local ? cap * 4 : 0;
    unsigned char *raw = mapped ? cli_kube_yaml_buffer(mapped) : local;
    if (!raw)
        return 0;
    size_t length = cli_kube_scalar_binary(node, raw);
    if (length == SIZE_MAX) {
        cli_kube_yaml_release(raw, mapped);
        return 0;
    }
    char *utf8 = (char *)raw + cap;
    size_t used = 0;
    for (size_t i = 0; i < length;) {
        uint32_t rune;
        unsigned width = utf8_decode(raw + i, length - i, &rune);
        if (utf8_valid(width, rune)) {
            memcpy(utf8 + used, raw + i, width);
            used += width;
            i += width;
        } else {
            memcpy(utf8 + used, "\xef\xbf\xbd", 3);
            used += 3;
            ++i;
        }
    }
    utf8[used] = 0;
    int index = write_string(doc, utf8, used);
    cli_kube_yaml_release(raw, mapped);
    return index;
}

int cli_kube_scalar_copy(yaml_document_t *doc, const yaml_node_t *node, int key)
{
    const char *text = (const char *)node->data.scalar.value;
    struct kube_scalar value = cli_kube_scalar_of(node);
    char number[KUBE_NUMBER_CAP];
    switch (value.type) {
    case KUBE_INVALID:
        return 0;
    case KUBE_STR:
    case KUBE_TIMESTAMP:
        return write_string(doc, text, node->data.scalar.length);
    case KUBE_BINARY:
        return write_binary(doc, node);
    case KUBE_NULL:
        return write_scalar(doc, LIT("null"), YAML_PLAIN_SCALAR_STYLE, key ? invalid_json : NULL);
    case KUBE_TRUE:
        text = "true";
        break;
    case KUBE_FALSE:
        text = "false";
        break;
    case KUBE_INT:
        if (key) {
            fmt(number, sizeof number, "%lld", (long long)value.integer);
            break;
        }
        if (!cli_kube_number_value(number, (double)value.integer))
            return 0;
        break;
    case KUBE_UINT:
        if (key) {
            fmt(number, sizeof number, "%llu", (unsigned long long)value.unsigned_integer);
            return write_scalar(doc, number, strlen(number), YAML_PLAIN_SCALAR_STYLE, invalid_json);
        }
        if (!cli_kube_number_value(number, (double)value.unsigned_integer))
            return 0;
        break;
    case KUBE_FLOAT:
        if (key ? !cli_kube_number_key(number, value.number)
                : !cli_kube_number_value(number, value.number))
            return 0;
        if (!key && !isfinite(value.number))
            return write_scalar(doc, number, strlen(number), YAML_PLAIN_SCALAR_STYLE, invalid_json);
        break;
    }
    if (value.type == KUBE_INT || value.type == KUBE_UINT || value.type == KUBE_FLOAT)
        text = number;
    size_t length = strlen(text);
    return key ? write_string(doc, text, length)
               : write_scalar(doc, text, length, YAML_PLAIN_SCALAR_STYLE, NULL);
}

int cli_kube_scalar_json_compatible(const yaml_node_t *node)
{
    return strcmp((const char *)node->tag, (const char *)invalid_json) != 0;
}
