/* Go html.EscapeString's entities, and bounded HTML page output built on them. */
#ifndef SUBSCALE_HTML_H
#define SUBSCALE_HTML_H
#include <stddef.h>

static inline const char *html_entity(unsigned char c)
{
    switch (c) {
    case '&':
        return "&amp;";
    case '<':
        return "&lt;";
    case '>':
        return "&gt;";
    case '"':
        return "&#34;";
    case '\'':
        return "&#39;";
    default:
        return NULL;
    }
}
struct html_buf {
    char *buf;
    size_t len, cap;
};
void html_format(struct html_buf *w, const char *f, ...) __attribute__((format(printf, 2, 3)));
void html_buf_escape(struct html_buf *w, const char *s, size_t n);
#endif
