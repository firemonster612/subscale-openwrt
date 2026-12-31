/* Read bounded form fields as Go's Request.FormValue does, for LocalAPI and c2n requests. */
#include "base/url.h"
#include "localapi/localapi_internal.h"
#include <stddef.h>
#include <string.h>

const char *localapi_form_lookup(const struct localapi_form_request *q, const char *key, char *out,
                                 size_t cap)
{
    if (!cap)
        return NULL;
    out[0] = 0;
    int sends_form =
        !strcmp(q->method, "POST") || !strcmp(q->method, "PUT") || !strcmp(q->method, "PATCH");
    if (q->form && sends_form) {
        int found = url_form_value(q->body, q->len, key, out, cap);
        if (found)
            return found > 0 ? out : NULL;
    }
    return url_form_value(q->query, strlen(q->query), key, out, cap) < 0 ? NULL : out;
}

const char *localapi_form_value(struct localapi_req *r, const char *key, char *out, size_t cap)
{
    struct localapi_form_request q = {
        .method = localapi_method(r), .query = localapi_query_text(r), .form = localapi_is_form(r)};
    q.body = localapi_body(r, &q.len);
    return localapi_form_lookup(&q, key, out, cap);
}
