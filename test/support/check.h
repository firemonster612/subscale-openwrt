/* Checks that name their case. A failed check prints the case (the function it sits in),
 * the check, and the values that differed, then aborts the test. Write one function per
 * case, so the failure says which behaviour broke. */
#ifndef SUBSCALE_TEST_CHECK_H
#define SUBSCALE_TEST_CHECK_H
#include "base/fmt.h"
#include <stdlib.h>
#include <string.h>

struct check_site {
    const char *test, *expr, *file;
    int line;
};
#define CHECK_SITE(expr) ((struct check_site){__func__, expr, __FILE__, __LINE__})
static inline _Noreturn void check_fail(struct check_site at, const char *detail)
{
    fd_printf(2, "FAIL %s: %s (%s:%d)%s\n", at.test, at.expr, at.file, at.line, detail);
    abort();
}
static inline void check_row(struct check_site at, int ok, const char *row)
{
    if (ok)
        return;
    char detail[256];
    fmt(detail, sizeof detail, "\n  for: \"%s\"", row);
    check_fail(at, detail);
}
static inline void check_int(struct check_site at, long long got, long long want)
{
    if (got == want)
        return;
    char detail[96];
    fmt(detail, sizeof detail, "\n  got:  %lld\n  want: %lld", got, want);
    check_fail(at, detail);
}
static inline void check_str(struct check_site at, const char *got, const char *want)
{
    if (!strcmp(got, want))
        return;
    char detail[512];
    fmt(detail, sizeof detail, "\n  got:  \"%s\"\n  want: \"%s\"", got, want);
    check_fail(at, detail);
}
/* cond holds. */
#define CHECK(cond) ((cond) ? (void)0 : check_fail(CHECK_SITE(#cond), ""))
/* cond holds for row, a string naming the table entry under test. */
#define CHECK_ROW(row, cond) check_row(CHECK_SITE(#cond), (cond) != 0, row)
/* Two integers, or two NUL-terminated strings, are equal. */
#define CHECK_INT(got, want) \
    check_int(CHECK_SITE(#got " == " #want), (long long)(got), (long long)(want))
#define CHECK_STR(got, want) check_str(CHECK_SITE(#got " == " #want), got, want)
#endif
