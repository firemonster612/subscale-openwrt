/* Turn absolute-URI proxy requests into bounded origin requests and CONNECT tunnels. */
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "base/stream.h"
#include "proto/http1.h"
#include "proxy/proxy_internal.h"
#include <string.h>
#include <strings.h>

static int hop_header(const char *name)
{
    static const char *const names[] = {"connection",
                                        "proxy-connection",
                                        "keep-alive",
                                        "proxy-authenticate",
                                        "proxy-authorization",
                                        "te",
                                        "trailer",
                                        "transfer-encoding",
                                        "upgrade",
                                        "host",
                                        "content-length",
                                        "x-forwarded-for"};
    for (unsigned i = 0; i < sizeof names / sizeof names[0]; i++)
        if (!strcasecmp(name, names[i]))
            return 1;
    return 0;
}
/* textproto.CanonicalMIMEHeaderKey for a name the parser has checked is a token: upper-case
 * the first letter and each after a hyphen, lower-case the rest. */
static void canonical_name(char *name)
{
    for (int upper = 1; *name; name++) {
        if (upper && ascii_is_lower(*name))
            *name -= 'a' - 'A';
        else if (!upper && ascii_is_upper(*name))
            *name += 'a' - 'A';
        upper = *name == '-';
    }
}
static char *field(char *line)
{
    char *colon = strchr(line, ':');
    if (!colon)
        return NULL;
    *colon++ = 0;
    colon += strspn(colon, " \t");
    return colon;
}
static int origin(struct proxy_client *c, char *method, char *target, char *headers,
                  const struct http1 *parser)
{
    struct stream_buffer *out = proxy_handshake_out(c);
    char *authority = target + 7, *path = strpbrk(authority, "/?#");
    int separator = path ? (unsigned char)*path : 0;
    if (separator == '#')
        return -1;
    if (path)
        *path = 0;
    if (proxy_address(&c->dst, authority, 80))
        return -1;
    char host[262];
    if (fmt_copy(host, sizeof host, authority) >= sizeof host)
        return -1;
    if (path)
        *path = (char)separator;
    const char *prefix = separator == '/' ? "" : "/";
    out->used = fmt((char *)out->data, sizeof out->data, "%s %s%s HTTP/1.1\r\nHost: %s\r\n", method,
                    prefix, path ? path : "", host);
    const char *connection = "", *forwarded = "";
    for (char *line = headers; *line;) {
        char *next = line + strlen(line) + 2;
        char *value = field(line);
        if (!value)
            return -1;
        if (!strcasecmp(line, "connection"))
            connection = value;
        if (!strcasecmp(line, "x-forwarded-for"))
            forwarded = value;
        line = next;
    }
    for (char *line = headers; *line;) {
        char *value = line + strlen(line) + 1;
        char *next = value + strlen(value) + 2;
        value += strspn(value, " \t");
        canonical_name(line);
        if (!hop_header(line) && !http1_header_token(connection, line) &&
            out->used < sizeof out->data)
            out->used += fmt((char *)out->data + out->used, sizeof out->data - out->used,
                             "%s: %s\r\n", line, value);
        line = next;
    }
    if (out->used >= sizeof out->data)
        return -1;
    char peer[NETADDR_TEXT_MAX];
    if (netaddr_format(&c->peer, peer, sizeof peer))
        return -1;
    out->used += fmt((char *)out->data + out->used, sizeof out->data - out->used,
                     "X-Forwarded-For: %s%s%s\r\nConnection: close\r\n", forwarded,
                     *forwarded ? ", " : "", peer);
    if (out->used >= sizeof out->data)
        return -1;
    if (parser->chunked)
        out->used += fmt((char *)out->data + out->used, sizeof out->data - out->used,
                         "Transfer-Encoding: chunked\r\n");
    else if (parser->has_length)
        out->used += fmt((char *)out->data + out->used, sizeof out->data - out->used,
                         "Content-Length: %llu\r\n", (unsigned long long)parser->remaining);
    if (out->used + 2 > sizeof out->data)
        return -1;
    memcpy(out->data + out->used, "\r\n", 2);
    out->used += 2;
    return 0;
}
struct proxy_request_line {
    char text[HTTP1_LINE_MAX];
    char *target;
};
static int request_field(void *ctx, const char *name, const char *value)
{
    struct proxy_request_line *line = ctx;
    if (!strcmp(name, ":path"))
        line->target = line->text + (value - line->text);
    return 0;
}
int proxy_http_request(struct proxy_client *c)
{
    struct stream_buffer *in = &c->relay.buffer[PROXY_CLIENT], *out = proxy_handshake_out(c);
    size_t head = 0;
    for (size_t i = 3; i < in->used; i++)
        if (!memcmp(in->data + i - 3, LIT("\r\n\r\n"))) {
            head = i + 1;
            break;
        }
    if (!head)
        return in->used == sizeof in->data ? -1 : 0;
    if (memchr(in->data, 0, head))
        return -1;
    struct proxy_request_line request;
    struct http1 parser;
    http1_init_request(&parser, request_field, NULL, &request);
    parser.target_line = request.text;
    parser.target_cap = sizeof request.text;
    size_t consumed;
    if (http1_feed(&parser, in->data, head, &consumed) < 0)
        return -1;
    in->data[head - 2] = in->data[head - 1] = 0;
    char *method = request.text, *target = request.target;
    char *headers = (char *)memchr(in->data, '\n', head) + 1;
    for (char *line = headers; line < (char *)in->data + head - 2;) {
        char *end = strstr(line, "\r\n");
        if (!end)
            return -1;
        end[0] = end[1] = 0;
        line = end + 2;
    }
    c->connect = !strcmp(method, "CONNECT");
    if (c->connect) {
        if (proxy_address(&c->dst, target, 0))
            return -1;
    } else if (strncmp(target, LIT("http://")) != 0 || origin(c, method, target, headers, &parser))
        return -1;
    size_t body = in->used - head;
    if (body > sizeof in->data - out->used)
        return -1;
    memmove(in->data + out->used, in->data + head, body);
    memcpy(in->data, out->data, out->used);
    in->used = out->used + body;
    out->used = 0;
    return 1;
}
