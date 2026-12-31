/* x509_roots(path) loads the certificates of a PEM bundle the way Go's pem.Decode reads
 * them: line endings, whitespace, long lines and chunk boundaries, and broken blocks. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/base64.h"
#include "base/fmt.h"
#include "crypto/x509.h"
#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum {
    PEM_MAX = 2048 /* one test certificate's PEM block */
};
static char dir[SCRATCH_PATH_MAX], path[SCRATCH_PATH_MAX];

static X509 *certificate(long serial)
{
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    X509 *cert = X509_new();
    CHECK(key && cert);
    CHECK(X509_set_version(cert, 2));
    CHECK(ASN1_INTEGER_set(X509_get_serialNumber(cert), serial));
    CHECK(X509_NAME_add_entry_by_txt(X509_get_subject_name(cert), "CN", MBSTRING_ASC,
                                     (const unsigned char *)"root", -1, -1, 0));
    CHECK(X509_set_issuer_name(cert, X509_get_subject_name(cert)));
    CHECK(ASN1_TIME_set(X509_getm_notBefore(cert), 1767225600));
    CHECK(ASN1_TIME_set(X509_getm_notAfter(cert), 2082758400));
    CHECK(X509_set_pubkey(cert, key));
    CHECK(X509_sign(cert, key, NULL));
    EVP_PKEY_free(key);
    return cert;
}
/* cert's PEM block with body lines of width characters, each ending in eol. */
static size_t pem(char *out, X509 *cert, size_t width, const char *eol)
{
    uint8_t der[1024], *p = der;
    int n = i2d_X509(cert, &p);
    CHECK(n > 0 && (size_t)n <= sizeof der);
    char body[1400];
    base64_encode(body, der, (size_t)n);
    size_t len = strlen(body), used = fmt(out, PEM_MAX, "-----BEGIN CERTIFICATE-----%s", eol);
    for (size_t at = 0; at < len; at += width)
        used += fmt(out + used, PEM_MAX - used, "%.*s%s",
                    (int)(len - at < width ? len - at : width), body + at, eol);
    used += fmt(out + used, PEM_MAX - used, "-----END CERTIFICATE-----%s", eol);
    CHECK(used < PEM_MAX);
    return used;
}
/* How many certificates x509_roots loads from a file holding text. */
static int loaded(const char *text, size_t n)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(fd >= 0 && write(fd, text, n) == (ssize_t)n && !close(fd));
    X509_STORE *store = x509_roots(path);
    CHECK(store);
    int count = sk_X509_OBJECT_num(X509_STORE_get0_objects(store));
    X509_STORE_free(store);
    return count;
}

static void line_endings(X509 *cert)
{
    char text[PEM_MAX];
    CHECK_INT(loaded(text, pem(text, cert, 64, "\n")), 1);
    CHECK_INT(loaded(text, pem(text, cert, 64, "\r\n")), 1);
    size_t n = pem(text, cert, 64, "\n");
    CHECK_INT(loaded(text, n - 1), 1); /* an END line without its newline */
    n = pem(text, cert, 64, " \t\n");
    CHECK_INT(loaded(text, n), 1); /* trailing spaces and tabs on every line */
}
/* Lines longer than the parser's line storage, inside and outside a block, across reads. */
static void long_lines(X509 *cert)
{
    static char text[4 * PEM_MAX];
    size_t n = 0;
    text[n++] = '#';
    memset(text + n, 'x', 700);
    n += 700;
    text[n++] = '\n';
    n += pem(text + n, cert, 1000, "\n");
    CHECK_INT(loaded(text, n), 1);
}
static void bundles(X509 *a, X509 *b)
{
    static char text[4 * PEM_MAX];
    size_t n = pem(text, a, 64, "\n");
    n += pem(text + n, b, 76, "\n");
    CHECK_INT(loaded(text, n), 2); /* the second block straddles a 512-byte read */
}
static void broken_blocks(X509 *cert)
{
    char text[PEM_MAX];
    size_t n = pem(text, cert, 64, "\n");
    char *end = strstr(text, "-----END");
    CHECK(end);
    CHECK_INT(loaded(text, (size_t)(end - text)), 0); /* no END line */
    memmove(end - 2, end - 1, (size_t)(text + n - end + 1));
    CHECK_INT(loaded(text, n - 1), 0); /* a body one character short */
    n = pem(text, cert, 64, "\n");
    char *body = strchr(text, '\n') + 1;
    *body = *body == 'A' ? 'B' : 'A';
    CHECK_INT(loaded(text, n), 0); /* base64 that no longer decodes to a certificate */
}

int main(void)
{
    scratch_unused_file(dir, path, sizeof path, "unit_x509_roots");
    X509 *a = certificate(1), *b = certificate(2);
    line_endings(a);
    long_lines(a);
    bundles(a, b);
    broken_blocks(a);
    X509_free(a);
    X509_free(b);
    scratch_remove(dir);
    return 0;
}
