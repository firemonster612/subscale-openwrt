/* Known-answer vectors for Ed25519 signatures. */
#include "kat.h"
static void test_ed25519(void)
{
    static const struct {
        const char *seed, *pub, *msg, *sig;
    } vectors[] = {
        {"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701"
         "cf9b46b"
         "d25bf5f0595bbe24655141438e7a100b"},
        {"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
         "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d"
         "0f11d8c"
         "387b2eaeb4302aeeb00d291612bb0c00"},
        {"c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
         "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
         "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f7609"
         "84dc659"
         "4a7c15e9716ed28dc027beceea1ec40a"},
    };
    for (size_t i = 0; i < 3; i++) {
        uint8_t seed[32], pub[32], msg[2], expected[64], sig[64], derived[32];
        kat_hex(seed, vectors[i].seed);
        kat_hex(pub, vectors[i].pub);
        size_t len = kat_hex(msg, vectors[i].msg);
        kat_hex(expected, vectors[i].sig);
        crypto_ed25519_pubkey(derived, seed);
        CHECK_ROW("RFC8032 public key", crypto_equal(pub, derived, 32));
        crypto_ed25519_sign(sig, msg, len, seed);
        CHECK_ROW("RFC8032 signature", crypto_equal(sig, expected, 64));
        CHECK_ROW("RFC8032 verify", crypto_ed25519_verify(expected, msg, len, pub) == 0);
        sig[0] ^= 1;
        CHECK_ROW("Ed25519 corrupt R", crypto_ed25519_verify(sig, msg, len, pub) == -1);
        memcpy(sig, expected, 64);
        uint8_t order[32];
        kat_hex(order, "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        unsigned carry = 0;
        for (unsigned j = 0; j < 32; j++) {
            carry += sig[32 + j] + order[j];
            sig[32 + j] = (uint8_t)carry;
            carry >>= 8;
        }
        CHECK_ROW("Ed25519 noncanonical S plus order",
                  crypto_ed25519_verify(sig, msg, len, pub) == -1);
        memcpy(sig + 32, order, 32);
        CHECK_ROW("Ed25519 S equals order", crypto_ed25519_verify(sig, msg, len, pub) == -1);
    }
}
int main(void)
{
    test_ed25519();
    return 0;
}
