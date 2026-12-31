/* The TLS verification a DERP node asks for, as tlsdial applies it: a raw-certificate pin,
 * a CertName naming another host, or InsecureForTests. */
#include "base/hex.h"
#include "base/netaddr.h"
#include "crypto/x509.h"
#include "derp/derpconn.h"
#include "proto/tls.h"
#include <stdint.h>
#include <string.h>

int derpconn_tls_options(struct tls_options *options, const struct derp_node *node,
                         uint8_t hash[DERPCONN_CERT_HASH_SIZE])
{
    const char *cert = node->certname, *host = node->hostname;
    *options = tls_https_options(host, NULL, 0);
    if (node->roots)
        options->verify.roots = node->roots;
    struct x509_options *verify = &options->verify;
    static const char pin_prefix[] = "sha256-raw:";
    enum {
        HEX_HASH = 2 * DERPCONN_CERT_HASH_SIZE
    };
    if (cert && !strncmp(cert, pin_prefix, sizeof pin_prefix - 1)) {
        const char *pin = cert + sizeof pin_prefix - 1;
        if (strlen(pin) != HEX_HASH || hex_decode(hash, pin, HEX_HASH))
            return -1;
        verify->mode = X509_VERIFY_PIN;
        verify->cert_sha256 = hash;
        struct netaddr ip;
        if (!netaddr_parse(&ip, host))
            verify->hostname = "";
        return 0;
    }
    if (cert && *cert) {
        verify->hostname = cert;
        /* tlsdial verifies a CertName naming another host despite InsecureForTests. */
        if (host && *host && strcmp(cert, host) != 0)
            return 0;
    }
    if (node->insecure_for_tests)
        verify->mode = X509_INSECURE;
    return 0;
}
