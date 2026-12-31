/* Exercise the firmware crypto, TLS and compression library ABIs. */
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <sodium.h>
#include <string.h>
#include <unistd.h>
#include <zstd.h>
#ifndef UTS_OMIT_QRCODES
#include <zlib.h>
#endif

static int mlkem_smoke(void)
{
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
    uint8_t pub[1184], ct[1088], secret[32], recovered[32];
    size_t pn = sizeof pub, cn = sizeof ct, sn = sizeof secret, rn = sizeof recovered;
    int ok = key && EVP_PKEY_get_raw_public_key(key, pub, &pn) == 1 && pn == sizeof pub;
    EVP_PKEY *peer = ok ? EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-768", NULL, pub, pn) : NULL;
    EVP_PKEY_CTX *enc = peer ? EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL) : NULL;
    EVP_PKEY_CTX *dec = key ? EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL) : NULL;
    ok = ok && enc && dec && EVP_PKEY_encapsulate_init(enc, NULL) == 1 &&
        EVP_PKEY_encapsulate(enc, ct, &cn, secret, &sn) == 1 && cn == sizeof ct && sn == 32 &&
        EVP_PKEY_decapsulate_init(dec, NULL) == 1 &&
        EVP_PKEY_decapsulate(dec, recovered, &rn, ct, cn) == 1 && rn == 32 &&
        !memcmp(secret, recovered, 32);
    EVP_PKEY_CTX_free(enc);
    EVP_PKEY_CTX_free(dec);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(key);
    if (!ok || write(1, "ML-KEM-768 PASS\n", 16) != 16)
        return -1;
#endif
    return 0;
}

static int zlib_smoke(void)
{
#ifndef UTS_OMIT_QRCODES
    unsigned char compressed[64], decoded[8];
    uLongf size = sizeof compressed, length = sizeof decoded;
    const unsigned char data[] = "QR PNG";
    if (compress2(compressed, &size, data, sizeof data, Z_BEST_COMPRESSION) != Z_OK ||
        uncompress(decoded, &length, compressed, size) != Z_OK ||
        length != sizeof data || memcmp(decoded, data, sizeof data))
        return -1;
    const char *version = zlibVersion();
    if (write(1, "zlib ", 5) < 0 || write(1, version, strlen(version)) < 0 ||
        write(1, "\n", 1) < 0)
        return -1;
#endif
    return 0;
}

int main(void)
{
    if (sodium_init() < 0 || !OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) ||
        mlkem_smoke() || zlib_smoke())
        return 1;
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx)
        return 1;
    SSL_CTX_free(ctx);
    ZSTD_DCtx *decoder = ZSTD_createDCtx();
    if (!decoder || ZSTD_isError(ZSTD_DCtx_setParameter(decoder, ZSTD_d_windowLogMax, 18))) {
        ZSTD_freeDCtx(decoder);
        return 1;
    }
    ZSTD_freeDCtx(decoder);
    const char *zstd = ZSTD_versionString();
    const char *ssl = OpenSSL_version(OPENSSL_VERSION);
    const char *sodium = sodium_version_string();
    if (write(1, ssl, strlen(ssl)) < 0 || write(1, "\nlibsodium ", 11) < 0 ||
        write(1, sodium, strlen(sodium)) < 0 || write(1, "\nlibzstd ", 9) < 0 ||
        write(1, zstd, strlen(zstd)) < 0 || write(1, "\n", 1) < 0)
        return 1;
    return 0;
}
