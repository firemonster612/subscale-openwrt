/* Known-answer vectors for the hashes, MACs and constant-time helpers. */
#include "kat.h"
static void test_hashes(void)
{
    uint8_t out[64];
    const char *long256 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    crypto_sha256(out, "abc", 3);
    kat_equal_hex(out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                  "NIST SHA256 abc");
    crypto_sha256(out, long256, strlen(long256));
    kat_equal_hex(out, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
                  "NIST SHA256 2 blocks");
    crypto_sha256_ctx c256;
    crypto_sha256_init(&c256);
    for (size_t i = 0; i < strlen(long256); i++)
        crypto_sha256_update(&c256, long256 + i, 1);
    crypto_sha256_final(&c256, out);
    kat_equal_hex(out, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
                  "SHA256 streaming");
    CHECK_ROW("BLAKE2s accepts digest length", crypto_blake2s(out, 32, 0, 0, "abc", 3) == 0);
    kat_equal_hex(out, "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
                  "RFC7693 BLAKE2s abc");
    CHECK_ROW("BLAKE2s invalid lengths",
              crypto_blake2s(out, 0, 0, 0, 0, 0) == -1 &&
                  crypto_blake2s(out, 33, 0, 0, 0, 0) == -1 &&
                  crypto_blake2s(out, 32, out, 33, 0, 0) == -1);
}
static void test_hmac(void)
{
    uint8_t out[32], key[131], msg[50];
    memset(key, 0x0b, 20);
    crypto_hmac_sha256(out, key, 20, "Hi There", 8);
    kat_equal_hex(out, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                  "RFC4231 HMAC case 1");
    crypto_hmac_sha256(out, "Jefe", 4, "what do ya want for nothing?", 28);
    kat_equal_hex(out, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                  "RFC4231 HMAC case 2");
    memset(key, 0xaa, 20);
    memset(msg, 0xdd, 50);
    crypto_hmac_sha256(out, key, 20, msg, 50);
    kat_equal_hex(out, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
                  "RFC4231 HMAC case 3");
    for (unsigned i = 0; i < 25; i++)
        key[i] = (uint8_t)(i + 1);
    memset(msg, 0xcd, 50);
    crypto_hmac_sha256(out, key, 25, msg, 50);
    kat_equal_hex(out, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
                  "RFC4231 HMAC case 4");
    memset(key, 0xaa, sizeof key);
    crypto_hmac_sha256(out, key, sizeof key,
                       "Test Using Larger Than Block-Size Key - Hash Key First", 54);
    kat_equal_hex(out, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
                  "RFC4231 HMAC long key");
}
static void test_blake2_kats(void)
{
    uint8_t key[32], in[256], out[32];
    for (unsigned i = 0; i < 32; i++)
        key[i] = (uint8_t)i;
    for (unsigned i = 0; i < 256; i++)
        in[i] = (uint8_t)i;
    crypto_blake2s(out, 32, key, 32, in, 0);
    kat_equal_hex(out, "48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49",
                  "BLAKE2 reference keyed 0");
    crypto_blake2s(out, 32, key, 32, in, 64);
    kat_equal_hex(out, "8975b0577fd35566d750b362b0897a26c399136df07bababbde6203ff2954ed4",
                  "BLAKE2 reference keyed 64");
    crypto_blake2s(out, 32, key, 32, in, 65);
    kat_equal_hex(out, "21fe0ceb0052be7fb0f004187cacd7de67fa6eb0938d927677f2398c132317a8",
                  "BLAKE2 reference keyed 65");
    crypto_blake2s(out, 32, key, 32, in, 255);
    kat_equal_hex(out, "3fb735061abc519dfe979e54c1ee5bfad0a9d858b3315bad34bde999efd724dd",
                  "BLAKE2 reference keyed 255");
    crypto_blake2s_ctx ctx;
    crypto_blake2s_init(&ctx, 32, key, 32);
    for (unsigned i = 0; i < 255; i++)
        crypto_blake2s_update(&ctx, in + i, 1);
    crypto_blake2s_final(&ctx, out);
    kat_equal_hex(out, "3fb735061abc519dfe979e54c1ee5bfad0a9d858b3315bad34bde999efd724dd",
                  "BLAKE2s keyed streaming");
    crypto_blake2s(out, 1, key, 32, "abc", 3);
    kat_equal_hex(out, "d1", "Python BLAKE2s output 1");
    crypto_blake2s(out, 16, key, 32, "abc", 3);
    kat_equal_hex(out, "61ba5f165c194692e09d12520cc4c74a", "Python BLAKE2s output 16");
    crypto_blake2s(out, 31, key, 32, "abc", 3);
    kat_equal_hex(out, "1a7605737083f8e87c85f90aa195b801a888199d47d44325468888f2a4bb82",
                  "Python BLAKE2s output 31");
    {
        uint8_t hkey[100];
        size_t n = kat_hex(hkey, "4a656665");
        crypto_hmac_blake2s(out, hkey, n, "what do ya want for nothing?", 28);
        kat_equal_hex(out, "90b6281e2f3038c9056af0b4a7e763cae6fe5d9eb4386a0ec95237890c104ff0",
                      "Python HMAC BLAKE2s");
    }
    {
        uint8_t hkey[100];
        size_t n =
            kat_hex(hkey,
                    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242"
                    "5262728292a2b2c2d2e2f"
                    "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f50515253545"
                    "5565758595a5b5c5d5e5f"
                    "60616263");
        crypto_hmac_blake2s(out, hkey, n, "what do ya want for nothing?", 28);
        kat_equal_hex(out, "b9486b93aa95b3de8200626125aa8c75c06f047df03ad64a4f9d0b9d7531bd6d",
                      "Python HMAC BLAKE2s");
    }
}
static void test_util(void)
{
    uint8_t a[64], b[64] = {0};
    memset(a, 0x55, sizeof a);
    crypto_wipe(a, sizeof a);
    CHECK_ROW("wipe and equality", crypto_equal(a, b, 64) && crypto_equal(0, 0, 0));
    b[63] = 1;
    CHECK_ROW("equality last byte", !crypto_equal(a, b, 64));
}
int main(void)
{
    test_hashes();
    test_hmac();
    test_blake2_kats();
    test_util();
    return 0;
}
