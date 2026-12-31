/* Render tlsdial's certificate errors for DERP diagnostics using the rejected certificate.
 * After Go crypto/x509 and Tailscale net/tlsdial. SPDX-License-Identifier: BSD-3-Clause. */
#define _GNU_SOURCE
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "crypto/x509.h"
#include <openssl/asn1.h>
#include <openssl/obj_mac.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

static void hostname_error(char *out, size_t cap, X509 *cert, const char *host)
{
    struct netaddr ip;
    int numeric = !netaddr_parse(&ip, host);
    GENERAL_NAMES *names = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
    char valid[384];
    size_t n = 0;
    for (int i = 0; i < sk_GENERAL_NAME_num(names) && n < sizeof valid; i++) {
        const GENERAL_NAME *name = sk_GENERAL_NAME_value(names, i);
        int type;
        const ASN1_STRING *value = GENERAL_NAME_get0_value(name, &type);
        if (!value || type != (numeric ? GEN_IPADD : GEN_DNS))
            continue;
        const unsigned char *bytes = ASN1_STRING_get0_data(value);
        int len = ASN1_STRING_length(value);
        if (numeric && type == GEN_IPADD && (len == 4 || len == 16)) {
            char text[NETADDR_TEXT_MAX];
            struct netaddr addr = {.family = len == 4 ? AF_INET : AF_INET6};
            memcpy(addr.ip, bytes, (size_t)len);
            netaddr_unmap(&addr);
            netaddr_format(&addr, text, sizeof text);
            n += fmt(valid + n, sizeof valid - n, "%s%s", n ? ", " : "", text);
        } else if (!numeric)
            n +=
                fmt(valid + n, sizeof valid - n, "%s%.*s", n ? ", " : "", len, (const char *)bytes);
    }
    GENERAL_NAMES_free(names);
    if (!n && X509_get_ext_by_NID(cert, NID_subject_alt_name, -1) < 0 &&
        X509_check_host(cert, host, 0, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, NULL) == 1)
        fmt_copy(out, cap,
                 "x509: certificate relies on legacy Common Name field, use SANs instead");
    else if (!n && numeric)
        fmt(out, cap,
            "x509: cannot validate certificate for %s because it doesn't contain any IP SANs",
            host);
    else if (!n)
        fmt(out, cap, "x509: certificate is not valid for any names, but wanted to match %s", host);
    else
        fmt(out, cap, "x509: certificate is valid for %s, not %s", valid, host);
}

static void validity_error(char *out, size_t cap, X509 *cert, int future, int pin)
{
    struct tm tm;
    char date[64], now[64];
    const ASN1_TIME *limit = future ? X509_get0_notBefore(cert) : X509_get0_notAfter(cert);
    if (!ASN1_TIME_to_tm(limit, &tm)) {
        fmt_copy(out, cap, "x509: certificate has expired or is not yet valid");
        return;
    }
    time_t boundary = timegm(&tm);
    if (pin) {
        fmt_time(date, sizeof date, boundary, 0, 0);
        fmt(out, cap,
            future ? "cert not yet valid until %.10s %.8s +0000 UTC; is your clock correct?"
                   : "cert expired %.10s %.8s +0000 UTC",
            date, date + 11);
        return;
    }
    fmt_time_local(now, sizeof now, time(NULL), 0);
    fmt_time(date, sizeof date, boundary, 0, 0);
    fmt(out, cap, "x509: certificate has expired or is not yet valid: current time %s is %s %s",
        now, future ? "before" : "after", date);
}

void x509_error_text(char *out, size_t cap, long code, const struct x509_options *options)
{
    X509 *cert = options->rejected ? *options->rejected : NULL;
    int pin = options->mode == X509_VERIFY_PIN;
    const char *text;
    switch (code) {
    case X509_V_ERR_HOSTNAME_MISMATCH:
    case X509_V_ERR_IP_ADDRESS_MISMATCH:
        if (cert && options->hostname && *options->hostname) {
            size_t n = 0;
            if (pin) {
                char host[256];
                flag_quote(host, sizeof host, options->hostname);
                n = fmt(out, cap, "cert does not match server name %s: ", host);
            }
            if (n < cap)
                hostname_error(out + n, cap - n, cert, options->hostname);
            return;
        }
        text = "x509: certificate does not match server name";
        break;
    case X509_V_ERR_CERT_HAS_EXPIRED:
    case X509_V_ERR_CERT_NOT_YET_VALID:
        if (cert) {
            validity_error(out, cap, cert, code == X509_V_ERR_CERT_NOT_YET_VALID, pin);
            return;
        }
        text = "x509: certificate has expired or is not yet valid";
        break;
    case X509_V_ERR_CERT_CHAIN_TOO_LONG:
        text = pin ? "unexpected multiple certs presented"
                   : "x509: too many intermediates for path length constraint";
        break;
    case X509_V_ERR_INVALID_PURPOSE:
        text = "x509: certificate specifies an incompatible key usage";
        break;
    case X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION:
        text = "x509: unhandled critical extension";
        break;
    default:
        text = pin ? "cert hash does not match expected cert hash"
                   : "x509: certificate signed by unknown authority";
        break;
    }
    fmt_copy(out, cap, text);
}
