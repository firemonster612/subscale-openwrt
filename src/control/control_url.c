/* The login server URL: which ones the client can dial, split into what it dials and names. */
#include "base/ascii.h"
#include "base/netaddr.h"
#include "base/url.h"
#include "control/control_dial.h"
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>

/* An LDH host name (RFC 1123): letters, digits and inner hyphens, in dot-separated labels of
 * 1 to 63 bytes. */
static int ldh_host_name(const char *host, size_t n)
{
    unsigned label = 0;
    for (size_t i = 0; i <= n; i++) {
        unsigned ch = (unsigned char)host[i];
        if (i == n || ch == '.') {
            if (!label || label > 63 || host[i - 1] == '-')
                return 0;
            label = 0;
        } else {
            if (!(ascii_is_alnum(ch) || (ch == '-' && label)))
                return 0;
            label++;
        }
    }
    return 1;
}
/* Validate authority before it can reach the HTTP/1 writer. No userinfo, path or query. */
int control_url_parse(struct control_url *out, const char *url)
{
    struct url_http u;
    if (url_http_split(&u, url) || u.authority_len >= sizeof out->authority ||
        u.host_len >= sizeof out->host || (*u.rest && strcmp(u.rest, "/") != 0))
        return -1;
    memcpy(out->authority, u.authority, u.authority_len);
    out->authority[u.authority_len] = 0;
    memcpy(out->host, u.host, u.host_len);
    out->host[u.host_len] = 0;
    struct netaddr ip;
    if (*u.authority == '[' ? netaddr_parse(&ip, out->host) || ip.family != AF_INET6
                            : !ldh_host_name(out->host, u.host_len))
        return -1;
    out->https = u.https;
    out->port = u.port;
    return 0;
}
