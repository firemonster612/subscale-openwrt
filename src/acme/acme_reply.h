/* Read the values an ACME order needs out of a CA's JSON reply. */
#ifndef SUBSCALE_ACME_REPLY_H
#define SUBSCALE_ACME_REPLY_H
#include <stddef.h>
#include <stdint.h>
/* Copy the JSON string member name of body into out; -1 when it is missing or too long. */
int acme_reply_string(const char *body, size_t len, const char *name, char *out, size_t cap);
/* Copy the JSON string member name of body into out, cut to fit; "" when it is missing. */
void acme_reply_text(const char *body, size_t len, const char *name, char *out, size_t cap);
/* The Unix seconds of the RFC 3339 time in member name of object; -1 when there is none. */
int acme_reply_time(const char *object, size_t len, const char *name, int64_t *out);
#endif
