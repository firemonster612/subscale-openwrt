/* Exercise the posture c2n route through the normal request dispatcher. */
#include "../support/check.h"
#include "control/control.h"
#include "ipn/ipn.h"
#include "localapi/localapi.h"
#include "prefs/ipn_prefs.h"
#include <stdint.h>
#include <string.h>

int main(void)
{
    uint8_t request[] = "GET /posture/identity?hwaddrs=true HTTP/1.1\r\nHost: test\r\n\r\n";
    static const char want[] = "HTTP/1.1 200 OK\r\nConnection: close\r\n"
                               "Content-Type: application/json\r\n\r\n"
                               "{\"PostureDisabled\":true}\n";
    struct ipn_c2n_reply reply = localapi_c2n(request, sizeof request - 1);
    CHECK(reply.len == sizeof want - 1 && !memcmp(reply.body, want, reply.len));
    localapi_c2n_release();
}
