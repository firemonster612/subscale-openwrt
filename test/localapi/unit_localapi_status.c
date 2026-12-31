/* Status for a retained engine peer after the backend dropped its netmap. */
#include "../support/check.h"
#include "localapi/localapi_internal.h"
#include "proto/json_write.h"
#include <string.h>

int main(void)
{
    const uint8_t key[32] = {0xab};
    char body[1024];
    struct json_w w;
    json_w_init(&w, body, sizeof body - 1);
    localapi_status_peer(&w, NULL, NULL, 0, key);
    CHECK(!w.overflow);
    body[w.len] = 0;
    CHECK(strstr(body, "\"PublicKey\":\"nodekey:ab"));
    CHECK(strstr(body, "\"HostName\":\"\""));
    CHECK(strstr(body, "\"TailscaleIPs\":null"));
    CHECK(strstr(body, "\"Online\":false"));
    CHECK(strstr(body, "\"TaildropTarget\":0"));
    CHECK(strstr(body, "\"InNetworkMap\":false"));
    CHECK(strstr(body, "\"InMagicSock\":false"));
    CHECK(strstr(body, "\"InEngine\":true"));
    return 0;
}
