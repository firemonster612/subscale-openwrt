/* Map a LocalAPI file-put request to its PeerAPI address and target. */
#include "localapi/localapi_file_request.h"
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "ipn/ipn.h"
#include "localapi/localapi_file_mime.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "taildrop/taildrop.h"
#include <string.h>

void localapi_file_put_header(struct localapi_req *r, const char *name, const char *value)
{
    if (strcmp(name, "content-type") != 0 || strcmp(localapi_method(r), "POST") != 0)
        return;
    struct file_put_request *q = file_put_request(r);
    if (!q->content_seen) {
        q->content_seen = 1;
        q->content_error =
            localapi_file_mime_parameter(value, "boundary", q->boundary, sizeof q->boundary);
    }
}
static struct netaddr find_target(const char *id, size_t len)
{
    const struct netmap *m = ipn_netmap();
    struct netaddr address = {0};
    for (const struct nm_node *n = netmap_first(m, netmap_state(m)->peers); n;
         n = netmap_next(m, n))
        if (len == n->stable_id.len && !memcmp(id, netmap_string(m, n->stable_id), len) &&
            taildrop_target(m, n)) {
            netmap_peerapi(m, n, &address);
            break;
        }
    return address;
}
const char *localapi_file_put_target(struct localapi_req *r, struct netaddr *address)
{
    metric_inc(FILE_PUT);
    const char *error = localapi_file_target_error();
    if (error) {
        localapi_reply_error(r, 500, error);
        return NULL;
    }
    const char *suffix = localapi_path_rest(r);
    int post = strcmp(localapi_method(r), "POST") == 0;
    const char *slash = post ? suffix + strlen(suffix) : strchr(suffix, '/');
    if (!slash) {
        localapi_reply_error(r, 400, "bogus URL");
        return NULL;
    }
    *address = find_target(suffix, (size_t)(slash - suffix));
    if (!address->family) {
        localapi_reply_error(r, 404, "node not found");
        return NULL;
    }
    if (!post)
        return slash + 1;
    const struct file_put_request *q = file_put_request(r);
    error = q->content_seen ? q->content_error : "mime: no media type";
    if (error) {
        char msg[128];
        fmt(msg, sizeof msg, "invalid Content-Type for multipart POST: %s", error);
        localapi_reply_error(r, 400, msg);
        return NULL;
    }
    return q->boundary;
}
int localapi_file_put_path(char *path, size_t cap, const char *name)
{
    size_t used = sizeof "/v0/put/" - 1;
    if (used >= cap)
        return -1;
    memcpy(path, LIT("/v0/put/"));
    for (; *name && *name != '#'; name++) {
        unsigned char c = (unsigned char)*name;
        if (c < ' ' || c == 127)
            return -1;
        if (c == '%' &&
            (hex_digit((unsigned char)name[1]) < 0 || hex_digit((unsigned char)name[2]) < 0))
            return -1;
        if (ascii_is_alnum(c) || strchr("-._~!$&'()*+,/:;=?@[]%", c)) {
            if (used + 1 >= cap)
                return -1;
            path[used++] = (char)c;
        } else {
            if (used + 3 >= cap)
                return -1;
            path[used++] = '%';
            path[used++] = hex_upper[c >> 4];
            path[used++] = hex_upper[c & 15];
        }
    }
    path[used] = 0;
    return 0;
}
