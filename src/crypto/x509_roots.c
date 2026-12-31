/* Load bounded PEM roots, retaining Go's strict base64 acceptance rules. */
#define _POSIX_C_SOURCE 200809L
#include "base/ascii.h"
#include "base/base64.h"
#include "base/pages.h"
#include "crypto/crypto_backend.h"
#include "crypto/x509.h"
#include <errno.h>
#include <fcntl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>
#ifndef UTS_OMIT_BAKEDROOTS
#include "crypto/x509_roots.h"
#endif

enum {
    X509_ROOTS_MAX = 256
};

struct root_query {
    X509_STORE *store;
    const X509_NAME *subject;
};
static X509_LOOKUP_METHOD *x509_root_lookup;
static X509_STORE *x509_system_roots;
/* Go's net/bakedroots, ended by an empty row. */
static const struct baked_root {
    const uint8_t *der;
    size_t n;
} baked_roots[] = {
#ifndef UTS_OMIT_BAKEDROOTS
    {letsEncryptX1, sizeof letsEncryptX1 - 1},
    {letsEncryptYR, sizeof letsEncryptYR - 1},
#endif
    {NULL, 0}};

/* One PEM certificate block being base64-decoded into der. */
struct pem {
    uint8_t *der;
    struct base64_stream body;
    int active;
};
static void pem_begin(struct pem *p)
{
    p->active = 1;
    base64_stream_init(&p->body, p->der, X509_ROOT_SIZE);
}
/* Whether the block decoded cleanly, with the leftover bits its '=' padding implies. */
static int pem_complete(const struct pem *p)
{
    return p->active && !base64_stream_finish(&p->body);
}
/* A body line's base64, without the spaces, tabs and CRs Go's pem.Decode removes. */
static void pem_body(struct pem *p, const char *line, size_t ln)
{
    for (size_t j = 0; j < ln && p->active; j++)
        if (line[j] != ' ' && line[j] != '\t' && line[j] != '\r')
            base64_stream_feed(&p->body, line + j, 1);
}
static int root_add(struct root_query *query, const uint8_t *der, size_t n)
{
    if (sk_X509_OBJECT_num(X509_STORE_get0_objects(query->store)) >= X509_ROOTS_MAX)
        return 0;
    const uint8_t *p = der;
    X509 *cert = d2i_X509(NULL, &p, (long)n);
    int added = 0;
    if (cert && p == der + n) {
        if (!query->subject || X509_NAME_cmp(X509_get_subject_name(cert), query->subject) == 0)
            added = X509_STORE_add_cert(query->store, cert);
    }
    X509_free(cert);
    (void)crypto_result(added);
    return added;
}
/* A bundle being scanned: the line being assembled and the block being decoded. */
struct pem_scan {
    struct root_query *query;
    struct pem pem;
    char *line;
    int partial, found;
};
enum {
    PEM_LINE_SIZE = 96 /* longer body lines pass on in fragments; longer others are not PEM */
};
/* Block decoding: the ln-byte line, whole, or a body fragment cut at the line storage and
 * ending before ch. A BEGIN or END line counts only when it starts a line. Returns the
 * length of the next line begun. */
static size_t pem_line(struct pem_scan *s, size_t ln, unsigned ch, int eof)
{
    char *line = s->line;
    if (!eof && ch == '\n' && ln && line[ln - 1] == '\r')
        ln--;
    while (ln && ascii_is_blank((unsigned char)line[ln - 1]))
        ln--;
    line[ln] = 0;
    if (!s->partial && !strcmp(line, "-----BEGIN CERTIFICATE-----"))
        pem_begin(&s->pem);
    else if (!s->partial && !strcmp(line, "-----END CERTIFICATE-----")) {
        if (pem_complete(&s->pem))
            s->found += root_add(s->query, s->pem.der, s->pem.body.len);
        s->pem.active = 0;
    } else
        pem_body(&s->pem, line, ln);
    /* Flush body fragments without treating their suffix as a new PEM line. */
    s->partial = ch != '\n';
    if (!s->partial)
        return 0;
    line[0] = (char)ch;
    return 1;
}
/* Line assembly: append ch, or end the line at a newline. A line too long for the storage
 * passes on in fragments inside a body; elsewhere each extra byte overwrites the last, and
 * anything but trailing spaces and tabs stops the line matching BEGIN or END. */
static size_t pem_byte(struct pem_scan *s, size_t ln, unsigned ch, int eof)
{
    char *line = s->line;
    if (ch != '\n') {
        if (ln < PEM_LINE_SIZE - 1) {
            line[ln] = (char)ch;
            return ln + 1;
        }
        if (!s->pem.active || line[0] == '-') {
            if ((ch != ' ' && ch != '\t' && ch != '\r') || line[ln - 1] == '\r')
                line[0] = 0;
            line[ln - 1] = (char)ch;
            return ln;
        }
    }
    return pem_line(s, ln, ch, eof);
}
/* Read fixed chunks, decode one bounded PEM block at a time, never the bundle. */
static int root_scan(struct root_query *query, const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    /* Lookup has no callbacks: the one event-loop thread shares this scratch,
     * and untouched pages cost no RSS before the first certificate check. der goes
     * back to Linux after each scan. */
    static uint8_t chunk[512];
    static _Alignas(PAGES_MIN_SIZE) uint8_t der[X509_ROOT_SIZE];
    static char line[PEM_LINE_SIZE];
    struct pem_scan s = {.query = query, .pem = {.der = der}, .line = line};
    size_t ln = 0;
    for (;;) {
        ssize_t count = read(fd, chunk, sizeof chunk);
        if (count < 0 && errno == EINTR)
            continue;
        if (count < 0 || (!count && !ln))
            break;
        int eof = !count;
        if (eof) { /* Flush an unterminated END line. */
            chunk[0] = '\n';
            count = 1;
        }
        for (ssize_t i = 0; i < count; i++)
            ln = pem_byte(&s, ln, chunk[i], eof);
    }
    close(fd);
    (void)pages_discard(der, sizeof der);
    return s.found;
}
static int lookup_roots(X509_LOOKUP *lookup, X509_LOOKUP_TYPE type, const X509_NAME *subject,
                        X509_OBJECT *result)
{
    if (type != X509_LU_X509)
        return 0;
    X509_STORE *store = X509_LOOKUP_get_store(lookup);
    struct root_query query = {.store = store, .subject = subject};
    for (const struct baked_root *r = baked_roots; r->n; r++)
        root_add(&query, r->der, r->n);
    root_scan(&query, "/etc/ssl/certs/ca-certificates.crt");
    root_scan(&query, "/etc/ssl/cert.pem");
    X509_OBJECT *found =
        X509_OBJECT_retrieve_by_subject(X509_STORE_get0_objects(store), type, subject);
    return found && X509_OBJECT_set1_X509(result, X509_OBJECT_get0_X509(found));
}
/* Install bounded system/baked issuer lookup, or load the supplied root file. */
static int roots_load(X509_STORE *store, const char *path)
{
    if (!path) {
        if (!x509_root_lookup) {
            x509_root_lookup = X509_LOOKUP_meth_new("bounded system roots");
            if (!x509_root_lookup)
                return 0;
            X509_LOOKUP_meth_set_get_by_subject(x509_root_lookup, lookup_roots);
        }
        return X509_STORE_add_lookup(store, x509_root_lookup) != NULL;
    }
    struct root_query query = {.store = store};
    return root_scan(&query, path);
}

X509_STORE *x509_roots(const char *path)
{
    X509_STORE *store = path ? NULL : x509_system_roots;
    if (!store) {
        store = X509_STORE_new();
        if (!store)
            return NULL;
        roots_load(store, path);
        if (!path)
            x509_system_roots = store;
    }
    if (!path && !X509_STORE_up_ref(store))
        return NULL;
    return store;
}
