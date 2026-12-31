/* Helpers shared by the JSON parser and its error formatter. */
#ifndef SUBSCALE_JSON_INTERNAL_H
#define SUBSCALE_JSON_INTERNAL_H
#include "proto/json.h"
#include <stddef.h>

int json_scan(struct json_parser *p, const char *s, size_t n);

static inline const char *json_literal_text(enum json_tok tok)
{
    if (tok == JSON_TRUE)
        return "true";
    if (tok == JSON_FALSE)
        return "false";
    return "null";
}
#endif
