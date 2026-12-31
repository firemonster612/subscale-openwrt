/* Known-answer vectors for X25519, ChaCha20-Poly1305 and NaCl box. */
#include "base/random.h"
#include "kat.h"
static void test_x25519(void)
{
    uint8_t scalar[32], point[32], out[32], old[32];
    kat_hex(scalar, "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    kat_hex(point, "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    crypto_x25519(out, scalar, point);
    kat_equal_hex(out, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
                  "RFC7748 x25519");
    crypto_x25519(point, scalar, point);
    CHECK_ROW("X25519 output aliases point", !memcmp(point, out, 32));
    memset(scalar, 0, 32);
    memset(point, 0, 32);
    scalar[0] = point[0] = 9;
    for (unsigned i = 0; i < 1000; i++) {
        memcpy(old, scalar, 32);
        crypto_x25519(scalar, scalar, point);
        memcpy(point, old, 32);
        if (!i)
            kat_equal_hex(scalar,
                          "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079",
                          "RFC7748 1 iteration");
    }
    kat_equal_hex(scalar, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51",
                  "RFC7748 1000 iterations");
    kat_hex(scalar, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    crypto_x25519_base(out, scalar);
    kat_equal_hex(out, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
                  "RFC7748 Alice public key");
}
static const struct {
    const char *name, *key, *nonce, *pt, *ad, *ct;
} aead_vectors[] = {
    {"RFC8439 2.8.2", "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
     "070000004041424344454647",
     "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a2049662"
     "0492063"
     "6f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c207"
     "3756e73"
     "637265656e20776f756c642062652069742e",
     "50515253c0c1c2c3c4c5c6c7",
     "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69d"
     "a92728b"
     "1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4"
     "831d7bc"
     "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"},
    {"RFC8439 A.5", "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
     "000000000102030405060708",
     "496e7465726e65742d4472616674732061726520647261667420646f63756d656e74732076616c696420666f7"
     "2206120"
     "6d6178696d756d206f6620736978206d6f6e74687320616e64206d617920626520757064617465642c2072657"
     "06c6163"
     "65642c206f72206f62736f6c65746564206279206f7468657220646f63756d656e747320617420616e7920746"
     "96d652e"
     "20497420697320696e617070726f70726961746520746f2075736520496e7465726e65742d447261667473206"
     "1732072"
     "65666572656e6365206d6174657269616c206f7220746f2063697465207468656d206f74686572207468616e2"
     "0617320"
     "2fe2809c776f726b20696e2070726f67726573732e2fe2809d",
     "f33388860000000000004e91",
     "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb24c6cfc18755d43eea09ee94e3"
     "82d26b0"
     "bdb7b73c321b0100d4f03b7f355894cf332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1f"
     "f37c855"
     "9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4b9166c767b804d46a59b5216c"
     "de7a4e9"
     "9040c5a40433225ee282a1b0a06c523eaf4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f"
     "548271a"
     "0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a1049e617d91d361094fa68f0ff7"
     "7987130"
     "305beaba2eda04df997b714d6c6f2c29a6ad5cb4022b02709beead9d67890cbb22392336fea1851f38"},
    {"draft xchacha A.3.1", "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
     "404142434445464748494a4b4c4d4e4f5051525354555657",
     "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a2049662"
     "0492063"
     "6f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c207"
     "3756e73"
     "637265656e20776f756c642062652069742e",
     "50515253c0c1c2c3c4c5c6c7",
     "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4"
     "eda7e39"
     "ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b238356"
     "5d3fff9"
     "21f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49"},
};

static void test_aead_vectors(void)
{
    for (size_t v = 0; v < sizeof aead_vectors / sizeof aead_vectors[0]; v++) {
        uint8_t key[32], nonce[24], pt[512], ad[64], expected[528], out[528], saved[528];
        kat_hex(key, aead_vectors[v].key);
        size_t nlen = kat_hex(nonce, aead_vectors[v].nonce);
        size_t len = kat_hex(pt, aead_vectors[v].pt), alen = kat_hex(ad, aead_vectors[v].ad),
               clen = kat_hex(expected, aead_vectors[v].ct);
        CHECK_ROW(aead_vectors[v].name, clen == len + 16);
        if (nlen == 12)
            crypto_aead_seal(out, key, nonce, (struct crypto_bytes){pt, len},
                             (struct crypto_bytes){ad, alen});
        else
            crypto_xaead_seal(out, key, nonce, (struct crypto_bytes){pt, len},
                              (struct crypto_bytes){ad, alen});
        CHECK_ROW(aead_vectors[v].name, crypto_equal(out, expected, clen));
        int ret = nlen == 12
            ? crypto_aead_open(out, key, nonce, (struct crypto_bytes){expected, clen},
                               (struct crypto_bytes){ad, alen})
            : crypto_xaead_open(out, key, nonce, (struct crypto_bytes){expected, clen},
                                (struct crypto_bytes){ad, alen});
        CHECK_ROW("AEAD known ciphertext open", ret == 0 && crypto_equal(out, pt, len));
        memcpy(out, pt, len);
        if (nlen == 12)
            crypto_aead_seal(out, key, nonce, (struct crypto_bytes){out, len},
                             (struct crypto_bytes){ad, alen});
        else
            crypto_xaead_seal(out, key, nonce, (struct crypto_bytes){out, len},
                              (struct crypto_bytes){ad, alen});
        CHECK_ROW("AEAD seal in place", crypto_equal(out, expected, clen));
        ret = nlen == 12 ? crypto_aead_open(out, key, nonce, (struct crypto_bytes){out, clen},
                                            (struct crypto_bytes){ad, alen})
                         : crypto_xaead_open(out, key, nonce, (struct crypto_bytes){out, clen},
                                             (struct crypto_bytes){ad, alen});
        CHECK_ROW("AEAD open in place", ret == 0 && crypto_equal(out, pt, len));
        memcpy(out, expected, clen);
        out[clen - 1] ^= 1;
        memcpy(saved, out, clen);
        ret = nlen == 12 ? crypto_aead_open(out, key, nonce, (struct crypto_bytes){out, clen},
                                            (struct crypto_bytes){ad, alen})
                         : crypto_xaead_open(out, key, nonce, (struct crypto_bytes){out, clen},
                                             (struct crypto_bytes){ad, alen});
        CHECK_ROW("AEAD rejects bad tag without writing",
                  ret == -1 && crypto_equal(out, saved, clen));
        CHECK_ROW("AEAD short tag",
                  crypto_aead_open(out, key, nonce, (struct crypto_bytes){out, 15},
                                   (struct crypto_bytes){0}) == -1);
    }
}

static void test_aead_empty_and_scratch(void)
{
    uint8_t key[32], nonce[12], out[16];
    kat_hex(key, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    kat_hex(nonce, "070000004041424344454647");
    crypto_aead_seal(out, key, nonce, (struct crypto_bytes){0}, (struct crypto_bytes){0});
    kat_equal_hex(out, "a0784d7a4716f3feb4f64e7f4b39bf04", "Go AEAD empty message");
    CHECK_ROW("AEAD empty open",
              crypto_aead_open(0, key, nonce, (struct crypto_bytes){out, 16},
                               (struct crypto_bytes){0}) == 0);
    uint8_t msg[100 + 16], copy[sizeof msg];
    for (unsigned i = 0; i < 100; i++)
        msg[i] = (uint8_t)i;
    crypto_aead_seal(msg, key, nonce, (struct crypto_bytes){msg, 100}, (struct crypto_bytes){0});
    memcpy(copy, msg, sizeof msg);
    CHECK_ROW("AEAD one-pass open",
              crypto_aead_open_scratch(copy, key, nonce, sizeof copy) == 0 && copy[99] == 99);
    msg[0] ^= 1;
    CHECK_ROW("AEAD one-pass bad tag", crypto_aead_open_scratch(msg, key, nonce, sizeof msg) == -1);
    CHECK_ROW("AEAD one-pass short", crypto_aead_open_scratch(msg, key, nonce, 15) == -1);
}
/* Classic Alice/Bob NaCl box vector, also published in libsodium's box test. */
static void test_box(void)
{
    uint8_t priv[32], pub[32], nonce[24], key[32], msg[131], expected[147], out[147], saved[147];
    kat_hex(priv, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    kat_hex(pub, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    kat_hex(nonce, "69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37");
    kat_hex(
        msg,
        "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffce5ecbaaf33bd751a1ac728d45e"
        "6c6129"
        "6cdc3c01233561f41db66cce314adb310e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21"
        "af1fde"
        "048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f937763848645e0705");
    kat_hex(
        expected,
        "f3ffc7703f9400e52a7dfb4b3d3305d98e993b9f48681273c29650ba32fc76ce48332ea7164d96a4476fb8c531"
        "a1186a"
        "c0dfc17c98dce87b4da7f011ec48c97271d2c20f9b928fe2270d6fb863d51738b48eeee314a7cc8ab932164548"
        "e526ae"
        "90224368517acfeabd6bb3732bc0e9da99832b61ca01b6de56244a9e88d5f9b37973f622a43d14a6599b1f654c"
        "b45a74"
        "e355a5");
    CHECK_ROW("NaCl valid shared key", !crypto_box_beforenm(key, pub, priv));
    crypto_box_seal_afternm(out, msg, sizeof msg, nonce, key);
    CHECK_ROW("NaCl Alice/Bob box", crypto_equal(out, expected, sizeof out));
    CHECK_ROW("NaCl known box open",
              crypto_box_open_afternm(out, expected, sizeof expected, nonce, key) == 0 &&
                  crypto_equal(out, msg, sizeof msg));
    memcpy(out, msg, sizeof msg);
    crypto_box_seal_afternm(out, out, sizeof msg, nonce, key);
    CHECK_ROW("NaCl seal in place", crypto_equal(out, expected, sizeof out));
    CHECK_ROW("NaCl open in place",
              crypto_box_open_afternm(out, out, sizeof out, nonce, key) == 0 &&
                  crypto_equal(out, msg, sizeof msg));
    memcpy(out, expected, sizeof out);
    out[0] ^= 1;
    memcpy(saved, out, sizeof out);
    CHECK_ROW("NaCl rejects bad tag without writing",
              crypto_box_open_afternm(out, out, sizeof out, nonce, key) == -1 &&
                  crypto_equal(out, saved, sizeof out));
    CHECK_ROW("NaCl short tag", crypto_box_open_afternm(out, out, 15, nonce, key) == -1);
    crypto_box_seal_afternm(out, 0, 0, nonce, key);
    CHECK_ROW("NaCl empty message", crypto_box_open_afternm(0, out, 16, nonce, key) == 0);
}
/* Chunk boundaries and offsets must not change NaCl's tag-first wire bytes. */
static void test_streamed_box(void)
{
    uint8_t key[32], nonce[24], plain[8000], whole[8016], chunks[8016];
    random_bytes(key, sizeof key);
    random_bytes(nonce, sizeof nonce);
    random_bytes(plain, sizeof plain);
    crypto_box_seal_afternm(whole, plain, sizeof plain, nonce, key);
    struct crypto_box_stream mac;
    crypto_box_stream_init(&mac, nonce, key);
    for (size_t off = 0; off < sizeof plain;) {
        uint16_t random;
        random_bytes(&random, sizeof random);
        size_t n = 1 + random % 1024;
        if (n > sizeof plain - off)
            n = sizeof plain - off;
        crypto_box_stream_xor(chunks + 16 + off, plain + off, n, off, nonce, key);
        crypto_box_stream_update(&mac, chunks + 16 + off, n);
        off += n;
    }
    crypto_box_stream_tag(&mac, chunks);
    CHECK_ROW("8000-byte randomly chunked box seal", !memcmp(whole, chunks, sizeof whole));
}
int main(void)
{
    test_x25519();
    test_aead_vectors();
    test_aead_empty_and_scratch();
    test_box();
    test_streamed_box();
    return 0;
}
