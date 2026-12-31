/* Prove certificate cache validation, renewal thresholds and Linux storage formats. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "acme/acme_crypto.h"
#include "acme/acme_pair.h"
#include "acme/acme_renew.h"
#include "acme/acme_store.h"
#include "base/fmt.h"
#include <fcntl.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static struct acme_pair pair, cached;
static void certificate(EVP_PKEY *key, int64_t now, const char *usage)
{
    X509 *cert = X509_new();
    CHECK(cert && X509_set_version(cert, 2) && ASN1_INTEGER_set(X509_get_serialNumber(cert), 1));
    CHECK(X509_set_pubkey(cert, key));
    CHECK(ASN1_TIME_set(X509_getm_notBefore(cert), (time_t)(now - 3600)));
    CHECK(ASN1_TIME_set(X509_getm_notAfter(cert), (time_t)(now + 7200)));
    X509_NAME *name = X509_get_subject_name(cert);
    CHECK(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"node.ts.net",
                                     -1, -1, 0));
    CHECK(X509_set_issuer_name(cert, name));
    X509_EXTENSION *san = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, "DNS:node.ts.net");
    X509_EXTENSION *eku = X509V3_EXT_conf_nid(NULL, NULL, NID_ext_key_usage, usage);
    CHECK(san && eku && X509_add_ext(cert, san, -1) && X509_add_ext(cert, eku, -1));
    X509_EXTENSION_free(san);
    X509_EXTENSION_free(eku);
    CHECK(X509_sign(cert, key, EVP_sha256()));
    BIO *bio = BIO_new(BIO_s_mem());
    CHECK(bio && PEM_write_bio_X509(bio, cert));
    char *data;
    long len = BIO_get_mem_data(bio, &data);
    CHECK(len > 0 && (size_t)len <= sizeof pair.cert);
    pair.cert_len = (size_t)len;
    memcpy(pair.cert, data, pair.cert_len);
    BIO_free(bio);
    X509_free(cert);
}
int main(void)
{
    int64_t now = time(NULL);
    CHECK(!setenv("TS_DEBUG_ACME_DIRECTORY_URL", "http://test/directory", 1));
    EVP_PKEY *key = acme_key_new();
    CHECK(key);
    pair.key_len = acme_key_pem(key, pair.key);
    certificate(key, now, "serverAuth");
    CHECK(acme_pair_load_validity("node.ts.net", &pair, now));
    CHECK(!acme_pair_load_validity("other.ts.net", &pair, now));
    CHECK(!acme_pair_load_validity("node.ts.net", &pair, now + 7201));
    struct acme_previous previous;
    CHECK(!acme_previous(&pair, &previous) && !strcmp(previous.id, ".AQ"));
    CHECK(acme_renew_due("node.ts.net", now) == ACME_DUE_UNKNOWN);
    CHECK(acme_renew_decide("node.ts.net", &previous, NULL) == now + 3600);
    CHECK(acme_renew_due("node.ts.net", now + 3600) == ACME_DUE_NOT_YET);
    CHECK(acme_renew_due("node.ts.net", now + 3601) == ACME_DUE_NOW);
    const int64_t window[2] = {now + 10, now + 20};
    int64_t at = acme_renew_decide("node.ts.net", &previous, window);
    CHECK(at >= now + 10 && at < now + 20);
    acme_renew_forget("node.ts.net");
    CHECK(acme_renew_due("node.ts.net", now) == ACME_DUE_UNKNOWN);
    CHECK(!acme_pair_renew(&pair, now, INT64_C(7200000000000)));
    CHECK(acme_pair_renew(&pair, now, INT64_C(7200000000001)));
    char dir[1024], path[1200];
    scratch_dir(dir, sizeof dir, "acme-store");
    acme_store_init(dir, "mem:");
    CHECK(!acme_store_write("node.ts.net", &pair));
    const char *error;
    CHECK(acme_store_read("node.ts.net", &cached, &error) == ACME_CACHE_HIT);
    CHECK(cached.cert_len == pair.cert_len && !memcmp(cached.cert, pair.cert, pair.cert_len));
    EVP_PKEY *account = NULL;
    CHECK(!acme_store_account(&account));
    EVP_PKEY_free(account);
    for (unsigned i = 0; i < 3; i++) {
        const char *file = i == 0 ? "node.ts.net.crt"
            : i == 1              ? "node.ts.net.key"
                                  : "acme-account.key.pem";
        fmt(path, sizeof path, "%s/certs/%s", dir, file);
        struct stat st;
        CHECK(!stat(path, &st) && (st.st_mode & 0777) == (i == 0 ? 0644 : 0600));
        CHECK(!unlink(path));
    }
    fmt(path, sizeof path, "%s/certs", dir);
    struct stat st;
    CHECK(!stat(path, &st) && (st.st_mode & 0777) == 0700);
    CHECK(!rmdir(path));
    /* The certs directory is made with its parents; an error names the one that failed. */
    char state[1100], want[1200];
    fmt(path, sizeof path, "%s/file", dir);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0 && !close(fd));
    fmt(state, sizeof state, "%s/state", path);
    acme_store_init(state, "mem:");
    fmt(want, sizeof want, "mkdir %s: not a directory", state);
    const char *failed = acme_store_write("node.ts.net", &pair);
    CHECK(failed && !strcmp(failed, want));
    CHECK(!unlink(path) && !mkdir(path, 0755));
    CHECK(!acme_store_write("node.ts.net", &pair));
    for (unsigned i = 0; i < 2; i++) {
        fmt(want, sizeof want, "%s/certs/node.ts.net.%s", state, i ? "key" : "crt");
        CHECK(!unlink(want));
    }
    fmt(want, sizeof want, "%s/certs", state);
    CHECK(!rmdir(want) && !rmdir(state) && !rmdir(path) && !rmdir(dir));
    certificate(key, now, "clientAuth");
    CHECK(!acme_pair_load_validity("node.ts.net", &pair, now));
    CHECK(!setenv("TS_DEBUG_ACME_DIRECTORY_URL", "https://acme-v02.api.letsencrypt.org/directory",
                  1));
    certificate(key, now, "serverAuth");
    CHECK(!acme_pair_load_validity("node.ts.net", &pair, now));
    EVP_PKEY_free(key);
    return 0;
}
