/* Only failed self-issued certificates count as interception, and recovery is per host. */
#include "../support/check.h"
#include "base/loop.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "health/health_tls.h"
#include <openssl/objects.h>
#include <openssl/x509.h>

int main(void)
{
    CHECK(!loop_init());
    X509 *cert = X509_new();
    CHECK(cert);
    X509_NAME *name = X509_get_subject_name(cert);
    CHECK(X509_NAME_add_entry_by_NID(name, NID_commonName, MBSTRING_ASC,
                                     (const unsigned char *)"Fortinet test, CA", -1, -1, 0));
    CHECK(X509_NAME_add_entry_by_NID(name, NID_countryName, MBSTRING_ASC,
                                     (const unsigned char *)"GB", -1, -1, 0));
    CHECK(X509_set_issuer_name(cert, name));
    health_tls_certificate("relay-a.test", cert, 0);
    CHECK(!(health_visible() & HEALTH_BIT(TLS_CONNECTION)));
    health_tls_refresh();
    CHECK(health_visible() & HEALTH_BIT(TLS_CONNECTION));
    CHECK_STR(health_arg_at(HEALTH_TLS_CONNECTION, 0), "relay-a.test");
    CHECK_STR(health_arg_at(HEALTH_TLS_CONNECTION, 1),
              "likely intercepted connection; certificate is self-signed by CN=Fortinet test\\, "
              "CA,C=GB");
    health_tls_certificate("relay-b.test", cert, 0);
    health_tls_certificate("relay-b.test", cert, 1);
    health_tls_refresh();
    CHECK_INT(health_visible(), HEALTH_BIT(TLS_CONNECTION));
    CHECK_STR(health_arg_at(HEALTH_TLS_CONNECTION, 0), "relay-a.test");
    X509_NAME_ENTRY_free(X509_NAME_delete_entry(name, 0));
    health_tls_certificate("relay-a.test", cert, 0);
    health_tls_refresh();
    CHECK(!(health_visible() & HEALTH_BIT(TLS_CONNECTION)));
    X509_free(cert);
    return 0;
}
