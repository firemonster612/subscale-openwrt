/* HuJSON config files read as standard JSON, as the reference's hujson.Standardize does. */
#ifndef SUBSCALE_HUJSON_H
#define SUBSCALE_HUJSON_H
#include <stddef.h>

/* Turns HuJSON's comments and trailing commas in s into spaces, keeping the whitespace
 * inside comments; -1 for a comment that never ends (a line comment needs its newline) or a
 * comma alone in brackets. Without HuJSON support the text stays as it is and must be
 * standard JSON. */
#ifndef UTS_OMIT_HUJSONCONF
const char *hujson_standardize_error(char *s, size_t n, size_t *offset);
#else
static inline const char *hujson_standardize_error(char *s, size_t n, size_t *offset)
{
    (void)s;
    (void)n;
    (void)offset;
    return NULL;
}
#endif
static inline int hujson_standardize(char *s, size_t n)
{
    size_t offset;
    return hujson_standardize_error(s, n, &offset) ? -1 : 0;
}
#endif
