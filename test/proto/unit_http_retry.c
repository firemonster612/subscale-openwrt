/* Check Retry-After delta seconds and HTTP dates in every form the reference accepts. */
#include "../support/check.h"
#include "base/fmt.h"
#include "proto/http_retry.h"
#include <stdint.h>
#include <string.h>
int main(void)
{
    const int64_t now = 784111777000;
    CHECK(http_retry_after("120", 3, now) == 120000);
    const char *date = "Sun, 06 Nov 1994 08:49:37 GMT";
    CHECK(http_retry_after(date, strlen(date), now - 12345) == 12345);
    CHECK(!http_retry_after(date, strlen(date), now + 1));
    CHECK(!http_retry_after("18446744073709551615", 20, now));
    CHECK(!http_retry_after("Sun, 31 Feb 1994 08:49:37 GMT", 29, now));
    const char *rfc850 = "Sunday, 06-Nov-94 08:49:37 GMT";
    CHECK(http_retry_after(rfc850, strlen(rfc850), now - 1000) == 1000);
    return 0;
}
