/* Go-compatible HTML escaping and bounded page output. */
#include "base/html.h"
#include "base/fmt.h"
#include <stdarg.h>
#include <stddef.h>

void html_format(struct html_buf *w, const char *f, ...)
{
    if (w->len >= w->cap)
        return;
    va_list ap;
    va_start(ap, f);
    w->len += vfmt(w->buf + w->len, w->cap - w->len, f, ap);
    va_end(ap);
}

void html_buf_escape(struct html_buf *w, const char *s, size_t n)
{
    size_t start = 0;
    for (size_t i = 0; i < n; i++) {
        const char *entity = html_entity(s[i]);
        if (entity) {
            html_format(w, "%.*s%s", (int)(i - start), s + start, entity);
            start = i + 1;
        }
    }
    html_format(w, "%.*s", (int)(n - start), s + start);
}
