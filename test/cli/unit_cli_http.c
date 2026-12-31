/* client/local's error for a LocalAPI status the command did not want: 403 and 412 wrap the
 * body's message as AccessDeniedError and PreconditionsFailedError, any other status names
 * itself. serve's ETag mismatch is LocalAPI's 412 with a plain-text error. */
#include "../support/check.h"
#include "cli/cli.h"
#include "cli/cli_http.h"
#include <string.h>

static void expect(unsigned status, const char *body, const char *want)
{
    struct lc_response r = {status, strlen(body), (char *)body};
    CHECK(lc_check_status(&r, 200) == 1);
    CHECK_STR(cli_error_text(), want);
}

int main(void)
{
    expect(412, "etag mismatch\n", "Preconditions failed: etag mismatch");
    expect(412, "{\"error\":\"etag mismatch\"}", "Preconditions failed: etag mismatch");
    expect(403, "lock sign access denied\n", "Access denied: lock sign access denied");
    expect(500, "boom\n", "500 Internal Server Error: boom");
    expect(500, "{\"error\":\"boom\"}", "boom");
    return 0;
}
