/* Check SSH negotiation preferences, strict exchange ordering and malformed KEXINIT rejection. */
#include "../support/check.h"
#include "base/fmt.h"
#include "proto/ssh_kex.h"
#include <string.h>

static struct ssh_slice text(const char *s)
{
    return (struct ssh_slice){(const uint8_t *)s, strlen(s)};
}

static void negotiation(void)
{
    uint8_t packet[512], cookie[16] = {1};
    int n = ssh_kex_build(packet, sizeof packet, cookie);
    CHECK(n > 0 && !memcmp(packet + 1, cookie, 16));
    struct ssh_kexinit k;
    struct ssh_kex_choice chosen;
    CHECK(!ssh_kex_parse(&k, (struct ssh_slice){packet, (size_t)n}));
    k.lists[SSH_LIST_KEX] = text(
        "unknown,curve25519-sha256,mlkem768x25519-sha256,kex-strict-c-v00@openssh.com,ext-info-c");
    k.lists[SSH_LIST_HOSTKEY] = text("rsa-sha2-512,ssh-ed25519");
    k.lists[SSH_LIST_MAC_C2S] = text("");
    k.lists[SSH_LIST_MAC_S2C] = text("");
    k.follows = 1;
    CHECK(!ssh_kex_negotiate(&chosen, &k));
    CHECK(chosen.method == SSH_KEX_CURVE25519 && chosen.hostkey == 3 && chosen.strict &&
          chosen.ext_info && chosen.discard_guess);
    CHECK(ssh_kex_accept(&chosen, 30) == 1);
    CHECK(!ssh_kex_accept(&chosen, 30));
    CHECK(!ssh_kex_accept(&chosen, 21));
    CHECK(ssh_kex_accept(&chosen, 21) == -1);
    k.follows = 0;
    CHECK(!ssh_kex_negotiate(&chosen, &k));
    CHECK(ssh_kex_accept(&chosen, 2) == -1);
    CHECK(ssh_kex_accept(&chosen, 30) == -1);
    k.lists[SSH_LIST_KEX] = text("curve25519-sha256@libssh.org");
    CHECK(!ssh_kex_negotiate(&chosen, &k) && chosen.method == SSH_KEX_CURVE25519_ALIAS);
    chosen.discard_guess = 1;
    CHECK(!ssh_kex_accept(&chosen, 4) && chosen.discard_guess);
    CHECK(ssh_kex_accept(&chosen, 30) == 1);
    CHECK(!ssh_kex_accept(&chosen, 30));
    k.lists[SSH_LIST_CIPHER_S2C] = text("aes128-ctr");
    CHECK(ssh_kex_negotiate(&chosen, &k) == -1);
}

static void malformed(void)
{
    uint8_t packet[512], cookie[16] = {0};
    int n = ssh_kex_build(packet, sizeof packet, cookie);
    struct ssh_kexinit k;
    for (int i = 0; i < n; i++)
        CHECK(ssh_kex_parse(&k, (struct ssh_slice){packet, (size_t)i}) == -1);
    packet[n] = 0;
    CHECK(ssh_kex_parse(&k, (struct ssh_slice){packet, (size_t)n + 1}) == -1);
    packet[n - 1] = 1;
    CHECK(ssh_kex_parse(&k, (struct ssh_slice){packet, (size_t)n}) == -1);
    packet[n - 1] = 0;
    packet[n - 5] = 2;
    CHECK(ssh_kex_parse(&k, (struct ssh_slice){packet, (size_t)n}) == -1);
    CHECK(ssh_kex_build(packet, 20, cookie) == -1);
    struct ssh_kex_hash_input input = {0};
    uint8_t hash[32], out[65];
    crypto_sha256_ctx ctx;
    CHECK(ssh_kex_hash_start(&ctx, &input) || ssh_kex_hash_finish(hash, &ctx, &input) == -1);
    CHECK(ssh_kex_derive(out, sizeof out, &input, hash, hash, 'C') == -1);
}

int main(void)
{
    negotiation();
    malformed();
    fd_printf(1, "size struct ssh_kexinit: %zu bytes\n", sizeof(struct ssh_kexinit));
    fd_printf(1, "size struct ssh_kex_choice: %zu bytes\n", sizeof(struct ssh_kex_choice));
    fd_printf(1, "size struct ssh_kex_hash_input: %zu bytes\n", sizeof(struct ssh_kex_hash_input));
    return 0;
}
