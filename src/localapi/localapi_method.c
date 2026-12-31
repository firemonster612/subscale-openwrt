/* What a request's method means to its route: the bit the route table names it by, and the reply
 * to one the route does not take. */
#include "localapi/localapi_internal.h"
#include <stdint.h>
#include <string.h>

enum {
    OTHER_METHOD = 0x80
};
_Static_assert((LOCALAPI_WRITE_NONE & ((LOCALAPI_DELETE * 2 - 1) | OTHER_METHOD)) == 0,
               "LOCALAPI_WRITE_NONE must not match a parsed method");

unsigned localapi_method_bit(const char *m)
{
    static const char *const names[] = {"GET", "HEAD", "POST", "PATCH", "PUT", "DELETE"};
    for (unsigned i = 0; i < sizeof names / sizeof names[0]; i++)
        if (!strcmp(m, names[i]))
            return 1u << i;
    return OTHER_METHOD;
}

static const char *const wrong_method_text[] = {
    [LOCALAPI_WRONG_NONE] = NULL,
    [LOCALAPI_WRONG_WANT_GET] = "want GET",
    [LOCALAPI_WRONG_WANT_POST] = "want POST",
    [LOCALAPI_WRONG_WANT_GET_TARGETS] = "want GET to list targets",
    [LOCALAPI_WRONG_WANT_PUT_FILE] = "want PUT to put file",
    [LOCALAPI_WRONG_GET_REQUIRED] = "GET required",
    [LOCALAPI_WRONG_POST_REQUIRED] = "POST required",
    [LOCALAPI_WRONG_METHOD_NOT_ALLOWED] = "method not allowed",
    [LOCALAPI_WRONG_ONLY_GET] = "only GET allowed",
    [LOCALAPI_WRONG_ONLY_PATCH] = "only PATCH allowed",
    [LOCALAPI_WRONG_ONLY_POST] = "only POST allowed",
    [LOCALAPI_WRONG_UNSUPPORTED_METHOD] = "unsupported method",
    [LOCALAPI_WRONG_USE_GET] = "use GET",
    [LOCALAPI_WRONG_USE_GET_OR_POST] = "use GET or POST",
    [LOCALAPI_WRONG_USE_POST] = "use POST",
    [LOCALAPI_WRONG_PREFER_POST] = "want POST",
};
_Static_assert(sizeof wrong_method_text / sizeof wrong_method_text[0] == LOCALAPI_WRONG_COUNT,
               "the LocalAPI wrong-method table covers the enum");
/* The wrong-method replies the reference sends as 400 Bad Request; the others are 405. */
static const uint32_t wrong_method_bad_request = 1u << LOCALAPI_WRONG_WANT_GET |
    1u << LOCALAPI_WRONG_WANT_POST | 1u << LOCALAPI_WRONG_WANT_GET_TARGETS |
    1u << LOCALAPI_WRONG_WANT_PUT_FILE;
_Static_assert(LOCALAPI_WRONG_COUNT <= 32, "wrong-method replies fit the 400 set");
_Static_assert(LOCALAPI_WRONG_COUNT <= UINT8_MAX + 1, "wrong-method replies fit in a route byte");

unsigned localapi_wrong_method_status(const struct localapi_route *r)
{
    return wrong_method_bad_request >> r->wrong_method & 1 ? 400 : 405;
}
const char *localapi_wrong_method_text(const struct localapi_route *r)
{
    return wrong_method_text[r->wrong_method];
}
