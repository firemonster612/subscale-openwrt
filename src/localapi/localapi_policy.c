/* Read and reload device policy snapshots with the reference's scope syntax. */
#include "base/fmt.h"
#include "ipn/ipn_policy.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <string.h>
#include <strings.h>

static int scope_part(const char *s, size_t n, char *out, size_t cap)
{
    static const char *const scopes[] = {"Device", "Profile", "User"};
    size_t keylen = 0;
    while (keylen < n && s[keylen] != '(')
        keylen++;
    for (int i = 0; i < (int)(sizeof scopes / sizeof scopes[0]); i++) {
        if (strlen(scopes[i]) != keylen || strncasecmp(scopes[i], s, keylen) != 0)
            continue;
        if (n != keylen && (n < keylen + 2 || s[n - 1] != ')' || (!i && n != keylen + 2)))
            return -1;
        if (n == keylen || n == keylen + 2)
            fmt_copy(out, cap, scopes[i]);
        else
            fmt(out, cap, "%s%.*s", scopes[i], (int)(n - keylen), s + keylen);
        return i;
    }
    return -1;
}

void localapi_serve_policy(struct localapi_req *r)
{
    const char *suffix = localapi_path_rest(r);
    char scope[880] = "Device";
    const char *slash = strchr(suffix, '/');
    int kind = 0;
    if (*suffix)
        kind = scope_part(suffix, slash ? (size_t)(slash - suffix) : strlen(suffix), scope,
                          sizeof scope);
    if (kind >= 0 && slash) {
        char second[880];
        int next = scope_part(slash + 1, strlen(slash + 1), second, sizeof second);
        if (next <= kind)
            kind = -1;
        else if (!kind || !strchr(scope, '('))
            fmt_copy(scope, sizeof scope, second);
        else {
            size_t n = strlen(scope);
            fmt(scope + n, sizeof scope - n, "/%s", second);
        }
    }
    if (kind < 0) {
        char error[1024];
        fmt(error, sizeof error, "\"%s\" is not a valid scope", suffix);
        localapi_reply_error(r, 400, error);
        return;
    }
    if (strcmp(localapi_method(r), "POST") == 0)
        ipn_policy_reload();
    else if (strcmp(localapi_method(r), "GET") != 0) {
        localapi_reply_error(r, 405, "unsupported method");
        return;
    }
    struct json_w w;
    localapi_json_init(&w);
    ipn_policy_write(&w, scope);
    localapi_reply_json_indented(r, 200, &w);
}
