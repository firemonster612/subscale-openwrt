/* The control server's /key response over plain HTTP, before any key is known:
 * control_key_feed over two reads of at most 20 bytes and EOF, exactly as the connection
 * feeds it, then ctrlconn_key_feed on a body that names publicKey and carries any 80 bytes
 * after it. The reads cover the HTTP/1 head and a short JSON body; the second part reaches
 * the key token itself (69 bytes of "mkey:" and hex), its truncation at the 69-byte scratch
 * and its hex decoding, which a fully arbitrary body of tractable size never reaches.
 * cbmc-sources: src/control/control_key.c src/proto/ctrlconn.c src/proto/http1.c
 * cbmc-sources: src/proto/json.c src/base/parse.c src/base/hex.c src/base/utf8.c
 * cbmc-flags: --unwind 82
 */
#include "../cbmc.h"
#include "control/control_internal.h"
#include "proto/ctrlconn.h"
#include <string.h>

enum {
    READ_MAX = 20,
    VALUE = 80
};

void harness(void)
{
    control_key_request("controlplane.example", 0);
    for (int i = 0; i < 3; i++) {
        size_t n = 0;
        const uint8_t *p = i < 2 ? cbmc_input(READ_MAX, &n) : NULL;
        if (control_key_feed(p, n))
            break;
    }

    static const char prefix[] = "{\"publicKey\":\"";
    static struct ctrlconn_key key;
    size_t n;
    const uint8_t *value = cbmc_input(VALUE, &n);
    ctrlconn_key_init(&key);
    if (ctrlconn_key_feed(&key, (const uint8_t *)prefix, sizeof prefix - 1) >= 0 &&
        ctrlconn_key_feed(&key, value, n) >= 0)
        ctrlconn_key_feed(&key, NULL, 0);
}
