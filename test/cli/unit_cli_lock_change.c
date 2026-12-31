/* tailscale lock remove against a fake daemon: it checks the status, asks tka/affected-sigs
 * which nodes the removed key signed, signs each again with this node's key (keeping a
 * signature's wrapping key as the rotation key), and only then removes the key. */
#define _GNU_SOURCE
#include "../support/fake_localapi.h"
#include "cli_child.h"
#include <string.h>

#define K1 "1111111111111111111111111111111111111111111111111111111111111111"
#define K2 "2222222222222222222222222222222222222222222222222222222222222222"

static const char status[] = "{\"Enabled\":true,\"Head\":[1],\"PublicKey\":\"nlpub:" K1 "\","
                             "\"TrustedKeys\":[{\"Key\":\"nlpub:" K1
                             "\",\"Votes\":1},{\"Key\":\"nlpub:" K2 "\",\"Votes\":1}]}";
/* A direct NodeKeySignature in CBOR: SigKind 1, Pubkey "np" and 32 bytes of 0x33, and a
 * WrappingPubkey of 32 bytes of 0x44. */
static const char affected[] = "[\"owEBAlgibnAzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMwZYIERE"
                               "RERERERERERERERERERERERERERERERERERERERE\"]";

static void remove_re_signs(void)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "cli-lock-remove");
    char *argv[] = {"tailscale", api.flag, "lock", "remove", "tlpub:" K2}, out[512];
    struct cli_child cli;
    cli_child_start(&cli, 5, argv, CLI_STDOUT | CLI_STDERR);
    fake_localapi_reply(&api, "GET /localapi/v0/tka/status ", "200 OK", status);
    fake_localapi_reply(&api, "POST /localapi/v0/tka/affected-sigs ", "200 OK", affected);
    CHECK(api.body_len == 32 && strspn(api.body, "\x22") == 32);
    fake_localapi_reply(&api, "POST /localapi/v0/tka/sign ", "200 OK", "");
    CHECK_STR(api.body,
              "{\"NodeKey\":\"nodekey:"
              "3333333333333333333333333333333333333333333333333333333333333333\","
              "\"RotationPublic\":\"REREREREREREREREREREREREREREREREREREREREREQ=\"}");
    fake_localapi_reply(&api, "POST /localapi/v0/tka/modify ", "204 No Content", "");
    CHECK_STR(api.body,
              "{\"AddKeys\":null,\"RemoveKeys\":[{\"Kind\":1,\"Votes\":1,\"Public\":"
              "\"IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=\",\"Meta\":null}]}");
    CHECK(cli_child_finish(&cli, out, sizeof out) == 0);
    CHECK_STR(out, "");
    fake_localapi_close(&api);
}

int main(void)
{
    remove_re_signs();
    return 0;
}
