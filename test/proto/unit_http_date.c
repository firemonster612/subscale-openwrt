/* Check IMF-fixdate output and the three date forms Go's http.ParseTime accepts. */
#include "../support/check.h"
#include "base/fmt.h"
#include "proto/http_date.h"
#include <stdint.h>
#include <string.h>

static int64_t parsed(const char *s)
{
    int64_t t = 0;
    CHECK(!http_date_parse(s, strlen(s), &t));
    return t;
}
static int rejected(const char *s)
{
    int64_t t;
    return http_date_parse(s, strlen(s), &t) == -1;
}
int main(void)
{
    char date[30];
    CHECK(!http_date_format(date, 0) && !strcmp(date, "Thu, 01 Jan 1970 00:00:00 GMT"));
    CHECK(!http_date_format(date, 784111777) && !strcmp(date, "Sun, 06 Nov 1994 08:49:37 GMT"));
    CHECK(parsed(date) == 784111777);
    CHECK(parsed("Sunday, 06-Nov-94 08:49:37 GMT") == 784111777);
    CHECK(parsed("Sun Nov  6 08:49:37 1994") == 784111777);
    CHECK(parsed("Sun Nov 6 08:49:37 1994") == 784111777);
    CHECK(parsed("Monday, 31-Dec-68 23:59:59 GMT") == 3124223999);
    CHECK(parsed("Wednesday, 31-Dec-69 23:59:58 GMT") == -2);
    CHECK(rejected("Sun, 31 Feb 1994 08:49:37 GMT") && rejected("Sun, 06 Nov 1994 24:00:00 GMT"));
    CHECK(rejected("Sun, 06 Nov 1994 08:49:37 UTC") && rejected("Sun,") && rejected(""));
    /* Parsing stops at n: a terminator is not needed. */
    int64_t t;
    CHECK(!http_date_parse("Sun, 06 Nov 1994 08:49:37 GMTxyz", 29, &t) && t == 784111777);
    return 0;
}
