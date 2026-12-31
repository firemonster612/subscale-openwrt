/* ClientVersion output drops unknown fields and keeps the shared reply scratch bounded. */
#include "../support/check.h"
#include "localapi/localapi_internal.h"
#include "proto/json_write.h"
#include <string.h>

int main(void)
{
    char source[32768];
    struct json_w input, output;
    json_w_init(&input, source, sizeof source);
    json_obj(&input);
    json_key(&input, "Unknown");
    json_arr(&input);
    for (unsigned i = 0; i < 16376; i++)
        json_i64(&input, 0);
    json_i64(&input, 10);
    json_arr_end(&input);
    json_obj_end(&input);
    CHECK(!input.overflow && input.len == sizeof source);
    localapi_json_init(&output);
    localapi_client_version(&output, source, input.len);
    CHECK(!output.overflow && output.len == 2 && !memcmp(output.buf, "{}", 2));
    const char cv[] =
        "{\"Unknown\":1,\"NotifyText\":\"update\",\"NotifyURL\":\"https://example.com\","
        "\"Notify\":true,\"UrgentSecurityUpdate\":true,\"LatestVersion\":\"1.2.3\","
        "\"RunningLatest\":false}";
    localapi_json_init(&output);
    localapi_client_version(&output, cv, sizeof cv - 1);
    const char want[] =
        "{\"LatestVersion\":\"1.2.3\",\"UrgentSecurityUpdate\":true,"
        "\"Notify\":true,\"NotifyURL\":\"https://example.com\",\"NotifyText\":\"update\"}";
    CHECK(!output.overflow && output.len == sizeof want - 1);
    CHECK(!memcmp(output.buf, want, sizeof want - 1));
    json_w_init(&output, source, 4);
    localapi_client_version(&output, cv, sizeof cv - 1);
    CHECK(output.overflow && output.len <= output.cap);
    return 0;
}
