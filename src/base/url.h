/* Bounded URL path escaping and path/query decoding shared by HTTP callers. */
#ifndef SUBSCALE_URL_H
#define SUBSCALE_URL_H
#include <stddef.h>
#include <stdint.h>
/* An http or https URL as spans of its text: the authority up to the first '/', '?' or
 * '#', the host inside it without brackets, and the rest. */
struct url_http {
    const char *authority, *host, *rest;
    size_t authority_len, host_len;
    uint16_t port; /* the URL's, else the scheme's 80 or 443 */
    uint8_t https;
};
/* Returns 0, or -1 for another scheme, an empty host, an unclosed bracket, a bracket
 * followed by anything but a port, or a port outside 1..65535. An unbracketed host ends
 * at its first ':'. Callers apply their own policy to the parts. */
int url_http_split(struct url_http *u, const char *url);
/* Resolve an HTTP(S) reference as net/url.ResolveReference, using distinct output storage.
 * Returns -1 if it does not fit or has no HTTP(S) origin. */
int url_resolve(char *out, size_t cap, const char *base, const char *ref);
/* Return zero or -1 on malformed escaping, embedded NUL or insufficient space. */
int url_escape(char *out, size_t cap, const char *text);
int url_unescape(char *out, size_t cap, const char *path);
int url_form_type(const char *content_type);
/* Advance the byte offset past each match so repeated fields can be read in order. */
int url_form_next(const char *s, size_t len, size_t *at, const char *name, char *out, size_t cap);
/* Decode into out the value of the first member of a query string or form-encoded body
 * (len bytes, no NUL needed) whose decoded key is name, as url.ParseQuery does. A bare
 * key has an empty value. Returns 1 found, 0 absent, -1 when the value cannot be decoded
 * into out, which is then "". */
int url_form_value(const char *s, size_t len, const char *name, char *out, size_t cap);
/* url_form_value over a NUL-terminated query: out, or NULL when absent or undecodable. */
const char *url_query(const char *query, const char *name, char *out, size_t cap);
#endif
