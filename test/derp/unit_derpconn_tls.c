/* derpconn_tls_options: a DERPNode's CertName and InsecureForTests become one x509 mode. */
#include "../support/check.h"
#include "crypto/x509.h"
#include "derp/derpconn.h"
#include "derp/derpconn_internal.h"
#include "proto/tls.h"
#include <stdint.h>
#include <string.h>

static struct tls_options options(const char *host, const char *certname, int insecure)
{
    static uint8_t hash[32];
    const struct derp_node node = {
        .hostname = host, .certname = certname, .insecure_for_tests = (uint8_t)insecure};
    struct tls_options o;
    CHECK(!derpconn_tls_options(&o, &node, hash));
    CHECK_STR(o.server_name, host);
    return o;
}
int main(void)
{
    static const char pin[] =
        "sha256-raw:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    struct tls_options o = options("derp.example.test", "", 0);
    CHECK(o.verify.mode == X509_VERIFY_CHAIN && !o.verify.hostname);
    o = options("derp.example.test", "front.example.test", 0);
    CHECK(o.verify.mode == X509_VERIFY_CHAIN && !strcmp(o.verify.hostname, "front.example.test"));
    o = options("derp.example.test", "", 1);
    CHECK(o.verify.mode == X509_INSECURE);
    o = options("derp.example.test", "derp.example.test", 1);
    CHECK(o.verify.mode == X509_INSECURE);
    /* A CertName naming another host is verified even with InsecureForTests, as tlsdial does. */
    o = options("derp.example.test", "front.example.test", 1);
    CHECK(o.verify.mode == X509_VERIFY_CHAIN && !strcmp(o.verify.hostname, "front.example.test"));
    /* A pin wins over InsecureForTests, and an IP host leaves only the pin to check. */
    o = options("derp.example.test", pin, 1);
    CHECK(o.verify.mode == X509_VERIFY_PIN && !o.verify.hostname &&
          o.verify.cert_sha256[0] == 0x00 && o.verify.cert_sha256[31] == 0xff);
    o = options("127.0.0.1", pin, 0);
    CHECK(o.verify.mode == X509_VERIFY_PIN && !strcmp(o.verify.hostname, ""));
    return 0;
}
