/* Apply Go/tlsdial certificate policy using OpenSSL chain and SAN verification. */
#include "crypto/x509.h"
#include "base/ascii.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "crypto/crypto.h"
#include "crypto/crypto_backend.h"
#include "health/health_tls.h"
#include <openssl/asn1.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/safestack.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

static int server_issuer(X509_STORE_CTX *store, X509 *cert, X509 *issuer);

/* How each mode treats the expected hostname. x509_verify checks the certificates the server
 * sent as the mode says: a chain to roots, or the pinned leaf. */
enum host_rule {
    HOST_IGNORED,
    HOST_CHECKED_IF_SET,
    HOST_REQUIRED
};
static const uint8_t host_rules[] = {
    [X509_VERIFY_CHAIN] = HOST_REQUIRED,
    [X509_VERIFY_CHAIN_OPTIONAL_NAME] = HOST_CHECKED_IF_SET,
    [X509_VERIFY_PIN] = HOST_CHECKED_IF_SET,
    [X509_INSECURE] = HOST_IGNORED,
    [X509_INNER_PROTOCOL_AUTHENTICATES] = HOST_CHECKED_IF_SET,
};

static bool valid_dns(const char *host, size_t n)
{
    bool first = true;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)host[i];
        if (c == '.') {
            if (first)
                return false;
            first = true;
            continue;
        }
        if (!(ascii_is_alnum(c) || c == '_' || (c == '-' && !first)))
            return false;
        first = false;
    }
    return !first;
}
/* Set the DNS name or IP address the peer's certificate must carry. Go strips IPv6
 * brackets/zones before IP SAN matching. */
static int expect_host(X509_VERIFY_PARAM *param, const char *host)
{
    if (!host || !*host)
        return 0;
    size_t n = strlen(host);
    const char *p = host;
    if (n >= 2 && host[0] == '[' && host[n - 1] == ']') {
        p++;
        n -= 2;
    }
    const char *zone = memchr(p, '%', n);
    size_t ip_len = zone ? (size_t)(zone - p) : n;
    char text[256];
    struct netaddr addr;
    if (ip_len < sizeof text) {
        memcpy(text, p, ip_len);
        text[ip_len] = 0;
        if (!netaddr_parse(&addr, text)) {
            netaddr_unmap(&addr);
            return X509_VERIFY_PARAM_set1_ip(param, addr.ip, netaddr_ip_len(addr.family));
        }
    }
    n = strlen(host);
    unsigned flags = X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS;
    if (!valid_dns(host, n))
        flags |= X509_CHECK_FLAG_NO_WILDCARDS;
    X509_VERIFY_PARAM_set_hostflags(param, flags);
    return X509_VERIFY_PARAM_set1_host(param, host, n);
}
/* Go crypto/x509 VerifyHostname only normalizes valid hosts and patterns.
 * Invalid names can still match exactly, ignoring ASCII case. */
static int match_dns(const uint8_t *pattern, size_t len, const char *host)
{
    size_t n = strlen(host), normalized = n;
    if (normalized && host[normalized - 1] == '.')
        normalized--;
    int wildcard = len > 2 && pattern[0] == '*' && pattern[1] == '.';
    size_t prefix = wildcard ? 2 : 0;
    if (valid_dns(host, normalized) && valid_dns((const char *)pattern + prefix, len - prefix)) {
        n = normalized;
        if (wildcard) {
            const char *dot = memchr(host, '.', n);
            if (!dot)
                return 0;
            n -= (size_t)(dot + 1 - host);
            host = dot + 1;
            pattern += 2;
            len -= 2;
        }
    }
    if (!n || (n == 1 && host[0] == '.') || n != len)
        return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char a = pattern[i], b = (unsigned char)host[i];
        if (ascii_is_upper(a))
            a += 'a' - 'A';
        if (ascii_is_upper(b))
            b += 'a' - 'A';
        if (a != b)
            return 0;
    }
    return 1;
}
static int check_host(X509 *cert, X509_VERIFY_PARAM *param)
{
    const char *host = X509_VERIFY_PARAM_get0_host(param, 0);
    if (!host)
        return 1;
    GENERAL_NAMES *names = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
    if (!names)
        return 0;
    int ok = 0;
    for (int i = 0; i < sk_GENERAL_NAME_num(names); i++) {
        GENERAL_NAME *name = sk_GENERAL_NAME_value(names, i);
        if (name->type == GEN_DNS) {
            const ASN1_STRING *dns = name->d.dNSName;
            if (match_dns(ASN1_STRING_get0_data(dns), (size_t)ASN1_STRING_length(dns), host))
                ok = 1;
        }
    }
    GENERAL_NAMES_free(names);
    return ok;
}
static int verify_hostname(int ok, X509_STORE_CTX *store)
{
    if (ok || X509_STORE_CTX_get_error(store) != X509_V_ERR_HOSTNAME_MISMATCH || ERR_peek_error())
        return ok;
    if (!check_host(X509_STORE_CTX_get0_cert(store), X509_STORE_CTX_get0_param(store)))
        return 0;
    X509_STORE_CTX_set_error(store, X509_V_OK);
    return 1;
}
static int checks_chain(enum x509_mode mode)
{
    return mode == X509_VERIFY_CHAIN || mode == X509_VERIFY_CHAIN_OPTIONAL_NAME ||
        mode == X509_INNER_PROTOCOL_AUTHENTICATES;
}
int x509_configure(SSL *ssl, struct x509_options *options)
{
    SSL_set_app_data(ssl, options);
    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    X509_VERIFY_PARAM_set_depth(param, X509_MAX_CHAIN - 2);
    /* Go checks EKUs but ignores leaf keyUsage. SSL_SERVER purpose also checks
     * keyUsage and rejects empty EKUs, so the callback checks Go's EKU policy. */
    if (!X509_VERIFY_PARAM_set_purpose(param, X509_PURPOSE_ANY) ||
        !X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_PARTIAL_CHAIN))
        return crypto_result(0);
    if (options->now)
        X509_VERIFY_PARAM_set_time(param, (time_t)options->now);
    enum host_rule host = host_rules[options->mode];
    const char *name = options->mode == X509_INNER_PROTOCOL_AUTHENTICATES
        ? SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name)
        : options->hostname;
    if (host != HOST_IGNORED) {
        if (name && *name) {
            if (!expect_host(param, name))
                return crypto_result(0);
        } else if (host == HOST_REQUIRED)
            return crypto_result(0);
    }
    if (!checks_chain(options->mode))
        return crypto_result(1);
    X509_STORE *store = x509_roots(options->roots);
    if (!store) {
        ERR_clear_error();
        return options->mode == X509_INNER_PROTOCOL_AUTHENTICATES ? 0 : -1;
    }
    X509_STORE_set_check_issued(store, server_issuer);
    int ok = SSL_set1_verify_cert_store(ssl, store);
    X509_STORE_free(store);
    return crypto_result(ok);
}
/* A DERP server sends its key in a self-signed certificate named derpkey<hex key> after
 * its chain (derpserver.MetaCert, v1.104.7); it is not part of the chain. */
static int is_derp_meta_cert(X509 *cert)
{
    X509_NAME *subject = X509_get_subject_name(cert);
    int i = X509_NAME_get_index_by_NID(subject, NID_commonName, -1);
    if (i < 0)
        return 0;
    ASN1_STRING *name = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(subject, i));
    return ASN1_STRING_length(name) >= 7 && !memcmp(ASN1_STRING_get0_data(name), LIT("derpkey"));
}
/* Go treats critical SKID and AKID as unhandled, even on trusted roots. */
static int extensions(X509 *cert)
{
    for (int i = 0; i < X509_get_ext_count(cert); i++) {
        X509_EXTENSION *ext = X509_get_ext(cert, i);
        int nid = OBJ_obj2nid(X509_EXTENSION_get_object(ext));
        if (X509_EXTENSION_get_critical(ext) &&
            (nid == NID_subject_key_identifier || nid == NID_authority_key_identifier))
            return 0;
    }
    EXTENDED_KEY_USAGE *eku = X509_get_ext_d2i(cert, NID_ext_key_usage, NULL, NULL);
    if (!eku)
        return X509_get_ext_by_NID(cert, NID_ext_key_usage, -1) < 0;
    int ok = sk_ASN1_OBJECT_num(eku) == 0;
    for (int i = 0; i < sk_ASN1_OBJECT_num(eku); i++) {
        int nid = OBJ_obj2nid(sk_ASN1_OBJECT_value(eku, i));
        if (nid == NID_server_auth || nid == NID_anyExtendedKeyUsage)
            ok = 1;
    }
    EXTENDED_KEY_USAGE_free(eku);
    return ok;
}
/* OpenSSL chooses one issuer before checking signatures and EKUs. Check both while
 * selecting candidates, as Go's chain building, crypto/x509/verify.go, so a same-subject
 * CA with the wrong key cannot hide the signing CA. Use Go's EKU policy here to retain
 * empty EKUs and leaf keyUsage parity. */
static int server_issuer(X509_STORE_CTX *store, X509 *cert, X509 *issuer)
{
    (void)store;
    if (X509_check_issued(issuer, cert) != X509_V_OK || !extensions(issuer))
        return 0;
    int marked = ERR_set_mark();
    int ok = X509_verify(cert, X509_get0_pubkey(issuer)) == 1;
    if (marked)
        ERR_pop_to_mark();
    else
        ERR_clear_error();
    return ok;
}
static int pin_matches(X509 *cert, const struct x509_options *o, int count)
{
    uint8_t digest[32];
    unsigned n = 0;
    return count == 1 && X509_digest(cert, EVP_sha256(), digest, &n) && n == 32 &&
        crypto_equal(digest, o->cert_sha256, 32);
}
static int verify_pin(X509_STORE_CTX *store, const struct x509_options *o, int count)
{
    X509 *leaf = X509_STORE_CTX_get0_cert(store);
    if (!pin_matches(leaf, o, count)) {
        X509_STORE_CTX_set_error(store,
                                 count > 1 ? X509_V_ERR_CERT_CHAIN_TOO_LONG
                                           : X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    }
    X509_VERIFY_PARAM *param = X509_STORE_CTX_get0_param(store);
    const char *host = X509_VERIFY_PARAM_get0_host(param, 0);
    char *ip = host ? NULL : X509_VERIFY_PARAM_get1_ip_asc(param);
    /* A configured name is either DNS or IP. NULL for both is an allocation
     * failure, not permission to skip the pinned certificate's identity. */
    int ok = (!o->hostname || !*o->hostname || host || ip) && check_host(leaf, param) &&
        (!ip || X509_check_ip_asc(leaf, ip, 0) == 1);
    OPENSSL_free(ip);
    if (!ok) {
        X509_STORE_CTX_set_error(store, X509_V_ERR_HOSTNAME_MISMATCH);
        return 0;
    }
    ASN1_TIME *now = ASN1_TIME_set(NULL, o->now ? (time_t)o->now : time(NULL));
    if (!now)
        return 0;
    int before = ASN1_TIME_compare(X509_get0_notBefore(leaf), now);
    int after = ASN1_TIME_compare(X509_get0_notAfter(leaf), now);
    ASN1_TIME_free(now);
    if (before < -1 || before > 0 || after < 0) {
        X509_STORE_CTX_set_error(
            store, before > 0 ? X509_V_ERR_CERT_NOT_YET_VALID : X509_V_ERR_CERT_HAS_EXPIRED);
        return 0;
    }
    return 1;
}
/* A chain to the roots x509_configure set, whose leaf names the expected host. */
static int verify_chain(X509_STORE_CTX *store)
{
    X509_STORE_CTX_set_verify_cb(store, verify_hostname);
    if (!check_host(X509_STORE_CTX_get0_cert(store), X509_STORE_CTX_get0_param(store))) {
        X509_STORE_CTX_set_error(store, X509_V_ERR_HOSTNAME_MISMATCH);
        return 0;
    }
    int ok = X509_verify_cert(store) == 1;
    STACK_OF(X509) *chain = X509_STORE_CTX_get0_chain(store);
    for (int i = 0; ok && i < sk_X509_num(chain); i++)
        ok = extensions(sk_X509_value(chain, i));
    return ok;
}
int x509_verify(X509_STORE_CTX *store, void *arg)
{
    (void)arg;
    SSL *ssl = X509_STORE_CTX_get_ex_data(store, SSL_get_ex_data_X509_STORE_CTX_idx());
    const struct x509_options *o = SSL_get_app_data(ssl);
    STACK_OF(X509) *sent = X509_STORE_CTX_get0_untrusted(store);
    int count = 0;
    for (int i = 0; i < sk_X509_num(sent); i++)
        if (!i || !is_derp_meta_cert(sk_X509_value(sent, i)))
            count++;
    int bounded = count > 0 && count <= X509_MAX_CHAIN;
    int ok = bounded;
    if (ok && o->mode == X509_VERIFY_PIN)
        ok = verify_pin(store, o, count);
    else if (ok && checks_chain(o->mode))
        ok = verify_chain(store);
    if (!ok && X509_STORE_CTX_get_error(store) == X509_V_OK)
        X509_STORE_CTX_set_error(store, X509_V_ERR_APPLICATION_VERIFICATION);
    if (!ok && o->mode != X509_INNER_PROTOCOL_AUTHENTICATES && o->rejected && !*o->rejected) {
        X509 *cert = X509_STORE_CTX_get_current_cert(store);
        if (!cert)
            cert = X509_STORE_CTX_get0_cert(store);
        if (cert && X509_up_ref(cert))
            *o->rejected = cert;
    }
    if (o->track_health && checks_chain(o->mode)) {
        int marked = ERR_set_mark();
        health_tls_certificate(SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name),
                               X509_STORE_CTX_get0_cert(store), ok);
        if (marked)
            ERR_pop_to_mark();
        else
            ERR_clear_error();
    }
    if (bounded && o->mode == X509_INNER_PROTOCOL_AUTHENTICATES) {
        if (!ok)
            ERR_clear_error();
        X509_STORE_CTX_set_error(store, X509_V_OK);
        ok = 1;
    }
    return !crypto_result(ok);
}
