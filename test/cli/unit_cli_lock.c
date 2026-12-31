/* tailscale lock status and lock log against tka/status replies the test writes: a signed
 * node with two trusted keys, every filtered peer's address, a signature nested deeper than
 * the reference's decoder allows, the daemon failing closed, every member status prints as
 * text and JSON, a disablement value's hex error, lock sign's file: arguments, and
 * revoke-keys sending its keys and AUM and printing a recovery AUM larger than any we build. */
#define _GNU_SOURCE
#include "../support/fake_localapi.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "cli/cli_http.h"
#include "cli_child.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static char status[CLI_RESPONSE_MAX];
static size_t status_len;

/* The one request a lock command must send and the daemon's 200 reply to it. */
struct lock_call {
    const char *request; /* the start of its head; NULL: the command sends none */
    const char *reply;
    size_t reply_len;
    struct fake_localapi api; /* holds the request's body afterwards */
};
/* Runs tailscale lock <args> against a fake daemon answering call; its stdout and stderr into
 * out, and its exit code. */
static int lock(struct lock_call *call, int argc, char **args, char *out, size_t cap)
{
    fake_localapi_open(&call->api, "unit_cli_lock");
    char *argv[8] = {"tailscale", call->api.flag, "lock"};
    CHECK(argc <= 5);
    memcpy(argv + 3, args, (size_t)argc * sizeof *args);
    struct cli_child cli;
    cli_child_start(&cli, argc + 3, argv, CLI_STDOUT | CLI_STDERR);
    if (call->request)
        fake_localapi_reply_bytes(&call->api, call->request, "200 OK", call->reply,
                                  call->reply_len);
    int code = cli_child_finish(&cli, out, cap);
    fake_localapi_close(&call->api);
    return code;
}
/* Runs tailscale lock <args>, which must ask for tka/status (status) and nothing else. */
static int run_args(int argc, char **args, char *out, size_t cap)
{
    struct lock_call call = {
        .request = "GET /localapi/v0/tka/status ", .reply = status, .reply_len = status_len};
    return lock(&call, argc, args, out, cap);
}
static int run(char *command, char *out, size_t cap)
{
    return run_args(1, &command, out, cap);
}

static const char locked[] = "{\"Enabled\":true,\"Head\":[%s],\"PublicKey\":\"nlpub:%064x\","
                             "\"NodeKey\":\"nodekey:%064x\",\"NodeKeySigned\":%s,"
                             "\"NodeKeySignature\":%s,\"TrustedKeys\":[],\"VisiblePeers\":[],"
                             "\"FilteredPeers\":[%s],\"StateID\":7%s}";
static const char head[] = "0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1";

/* A signed node trusting two keys, as the reference prints it in the lock-cli scenario (its
 * transcript normalizes the keys and the signature's short Pubkey). */
static void signed_node(void)
{
    static char out[4096], want[1024];
    char k1[65], k2[65], k3[65]; /* the keys' hex: every digit 1, 2 or 3 */
    memset(k1, '1', 64);
    memset(k2, '2', 64);
    memset(k3, '3', 64);
    k1[64] = k2[64] = k3[64] = 0;
    status_len =
        fmt(status, sizeof status,
            "{\"Enabled\":true,\"Head\":[%s],\"PublicKey\":\"nlpub:%s\","
            "\"NodeKey\":\"nodekey:%s\",\"NodeKeySigned\":true,\"NodeKeySignature\":"
            "{\"SigKind\":1,\"Pubkey\":\"bnABAgMEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\","
            "\"KeyID\":\"ERERERERERERERERERERERERERERERERERERERERERE=\"},"
            "\"TrustedKeys\":[{\"Key\":\"nlpub:%s\",\"Votes\":1},"
            "{\"Key\":\"nlpub:%s\",\"Votes\":2}],\"VisiblePeers\":[],\"FilteredPeers\":[],"
            "\"StateID\":7}",
            head, k1, k3, k1, k2);
    CHECK(status_len < sizeof status);
    CHECK(run("status", out, sizeof out) == 0);
    fmt(want, sizeof want,
        "Tailnet Lock is ENABLED.\n\n"
        "This node is accessible under Tailnet Lock. Node signature:\n"
        "SigKind: direct\nPubkey: [AQIDB]\nKeyID: tlpub:%s\n\n"
        "This node's tailnet-lock key: tlpub:%s\n\n"
        "Trusted signing keys:\n\ttlpub:%s\t1\t(self)\n\ttlpub:%s\t2\t\n",
        k1, k1, k1, k2);
    CHECK_STR(out, want);
}

/* A peer with 40 IPv6 addresses: more than any fixed line buffer we would size. */
static void filtered_peer_addresses(void)
{
    static char out[8192], peer[4096], want[4096];
    size_t n = fmt(peer, sizeof peer,
                   "{\"Name\":\"p.ts.net.\",\"StableID\":\"nS\","
                   "\"NodeKey\":\"nodekey:00\",\"TailscaleIPs\":[");
    size_t w = fmt(want, sizeof want, "\tp.ts.net.\t");
    for (unsigned i = 0; i < 40; i++) {
        n += fmt(peer + n, sizeof peer - n, "%s\"fd7a:115c:a1e0::%x\"", i ? "," : "", i);
        w += fmt(want + w, sizeof want - w, "%sfd7a:115c:a1e0::%x", i ? "," : "", i);
    }
    fmt(peer + n, sizeof peer - n, "]}");
    fmt(want + w, sizeof want - w, "\tnS\tnodekey:00\n");
    status_len =
        fmt(status, sizeof status, locked, head, 1, 2, "true", "{\"SigKind\":1}", peer, "");
    CHECK(run("status", out, sizeof out) == 0);
    CHECK(strstr(out, want));
}

/* A signature nested at the decoder's 16 levels prints; 17 fail, and 30000 fail without
 * recursion before any member is read. */
static void nested_signature(void)
{
    static char out[65536], sig[30000 * 24];
    static const unsigned depths[] = {16, 17, 30000};
    for (unsigned d = 0; d < 3; d++) {
        unsigned levels = depths[d];
        size_t n = 0;
        for (unsigned i = 1; i < levels; i++)
            n += fmt(sig + n, sizeof sig - n, "{\"SigKind\":2,\"Nested\":");
        n += fmt(sig + n, sizeof sig - n, "{\"SigKind\":1}");
        for (unsigned i = 1; i < levels; i++)
            sig[n++] = '}';
        sig[n] = 0;
        status_len = fmt(status, sizeof status, locked, head, 1, 2, "true", sig, "", "");
        CHECK(status_len < sizeof status);
        int code = run("status", out, sizeof out);
        if (levels == 16) {
            CHECK(code == 0);
            CHECK(strstr(out, "\n                              SigKind: direct\n\n"));
        } else if (levels == 17) {
            CHECK(code == 1);
            CHECK_STR(out, "decoding: node key signature nested deeper than 16 levels\n");
        } else { /* beyond what the reply check reads */
            CHECK(code == 1);
            CHECK_STR(out,
                      "error: decoding tka/status: invalid JSON or nested deeper than "
                      "64 levels\n");
        }
    }
}

/* Failing closed: enabled, never accessible, the health warning in place of the node's state;
 * lock log names the limit when there is no chain to show. */
static void fail_closed(void)
{
    static const char warning[] = "Tailnet Lock is blocking every peer: this client's limit on "
                                  "trusted keys (64) was exceeded";
    static char out[8192], extra[256], want[1024];
    fmt(extra, sizeof extra, ",\"FailClosed\":\"%s\"", warning);
    status_len =
        fmt(status, sizeof status, locked, head, 1, 2, "false", "{\"SigKind\":1}", "", extra);
    CHECK(run("status", out, sizeof out) == 0);
    fmt(want, sizeof want,
        "Tailnet Lock is ENABLED.\n\n%s\n\nThis node's tailnet-lock key: tlpub:%064x\n\n", warning,
        1);
    CHECK_STR(out, want);
    status_len = fmt(status, sizeof status,
                     "{\"Enabled\":true,\"Head\":null,\"NodeKeySigned\":false%s}", extra);
    CHECK(run("log", out, sizeof out) == 1);
    fmt(want, sizeof want, "%s\n", warning);
    CHECK_STR(out, want);
}

/* Every member status prints, as text and as tslockjsonv1: a pre-auth trusted key with its
 * metadata, a visible peer whose nested signature carries a wrapping key, a filtered peer and
 * the state ID. The expected output is what the code printed before the status was decoded
 * once; the lock-cli scenario compares that code with the reference. */
static void every_member_status(void)
{
    status_len =
        fmt(status, sizeof status,
            "{\"Enabled\":true,\"Head\":[%s],\"PublicKey\":\"nlpub:%064x\","
            "\"NodeKey\":\"nodekey:%064x\",\"NodeKeySigned\":true,\"NodeKeySignature\":"
            "{\"SigKind\":1,\"Pubkey\":\"bnABAgMEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\","
            "\"KeyID\":\"ERERERERERERERERERERERERERERERERERERERERERE=\",\"Signature\":\"AQID\"},"
            "\"TrustedKeys\":[{\"Kind\":\"25519\",\"Key\":\"nlpub:%064x\",\"Votes\":1,"
            "\"Metadata\":{\"purpose\":\"pre-auth key\",\"authkey_stableid\":\"kS\"}},"
            "{\"Key\":\"nlpub:%064x\",\"Votes\":2}],"
            "\"VisiblePeers\":[{\"Name\":\"v.ts.net.\",\"StableID\":\"nV\","
            "\"TailscaleIPs\":[\"100.64.0.2\"],\"NodeKey\":\"nodekey:%064x\",\"NodeKeySignature\":"
            "{\"SigKind\":2,\"Nested\":{\"SigKind\":1},"
            "\"WrappingPubkey\":\"ERERERERERERERERERERERERERERERERERERERERERE=\"}}],"
            "\"FilteredPeers\":[{\"Name\":\"f.ts.net.\",\"StableID\":\"nF\","
            "\"TailscaleIPs\":[\"100.64.0.3\",\"fd7a::3\"],\"NodeKey\":\"nodekey:%064x\","
            "\"NodeKeySignature\":{\"SigKind\":1}}],\"StateID\":7}",
            head, 1, 3, 1, 2, 4, 5);
    CHECK(status_len < sizeof status);
}
static void every_member_text(void)
{
    static char out[8192], want[4096];
    every_member_status();
    CHECK(run("status", out, sizeof out) == 0);
    fmt(want, sizeof want,
        "Tailnet Lock is ENABLED.\n"
        "\n"
        "This node is accessible under Tailnet Lock. Node signature:\n"
        "SigKind: direct\n"
        "Pubkey: [AQIDB]\n"
        "KeyID: tlpub:1111111111111111111111111111111111111111111111111111111111111111\n"
        "\n"
        "This node's tailnet-lock key: tlpub:%064x\n"
        "\n"
        "Trusted signing keys:\n"
        "\ttlpub:%064x\t1\t(self)(pre-auth key kS)\n"
        "\ttlpub:%064x\t2\t\n"
        "\n"
        "The following nodes are locked out by tailnet lock and cannot connect to other nodes:\n"
        "\tf.ts.net.\t100.64.0.3,fd7a::3\tnF\tnodekey:%064x\n",
        1, 1, 2, 5);
    CHECK_STR(out, want);
}
static void every_member_json(void)
{
    static char out[8192], want[4096];
    char *json[] = {"status", "--json"};
    every_member_status();
    CHECK(run_args(2, json, out, sizeof out) == 0);
    fmt(want, sizeof want,
        "{\n"
        "  \"SchemaVersion\": \"1\",\n"
        "  \"Enabled\": true,\n"
        "  \"PublicKey\": \"tlpub:%064x\",\n"
        "  \"NodeKey\": \"nodekey:%064x\",\n"
        "  \"Head\": \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ\",\n"
        "  \"NodeKeySigned\": true,\n"
        "  \"NodeKeySignature\": {\n"
        "    \"SigKind\": \"direct\",\n"
        "    \"PublicKey\": "
        "\"tlpub:6e700102030400000000000000000000000000000000000000000000000000000000\",\n"
        "    \"KeyID\": "
        "\"tlpub:1111111111111111111111111111111111111111111111111111111111111111\",\n"
        "    \"Signature\": \"AQID\"\n"
        "  },\n"
        "  \"TrustedKeys\": [\n"
        "    {\n"
        "      \"Kind\": \"25519\",\n"
        "      \"Votes\": 1,\n"
        "      \"Public\": \"tlpub:%064x\",\n"
        "      \"Meta\": {\n"
        "        \"purpose\": \"pre-auth key\",\n"
        "        \"authkey_stableid\": \"kS\"\n"
        "      }\n"
        "    },\n"
        "    {\n"
        "      \"Votes\": 2,\n"
        "      \"Public\": \"tlpub:%064x\"\n"
        "    }\n"
        "  ],\n"
        "  \"VisiblePeers\": [\n"
        "    {\n"
        "      \"ID\": \"nV\",\n"
        "      \"DNSName\": \"v.ts.net.\",\n"
        "      \"TailscaleIPs\": [\n"
        "        \"100.64.0.2\"\n"
        "      ],\n"
        "      \"NodeKey\": \"nodekey:%064x\",\n"
        "      \"NodeKeySignature\": {\n"
        "        \"SigKind\": \"rotation\",\n"
        "        \"Signature\": \"\",\n"
        "        \"Nested\": {\n"
        "          \"SigKind\": \"direct\",\n"
        "          \"Signature\": \"\"\n"
        "        },\n"
        "        \"WrappingPublicKey\": "
        "\"tlpub:1111111111111111111111111111111111111111111111111111111111111111\"\n"
        "      }\n"
        "    }\n"
        "  ],\n"
        "  \"FilteredPeers\": [\n"
        "    {\n"
        "      \"ID\": \"nF\",\n"
        "      \"DNSName\": \"f.ts.net.\",\n"
        "      \"TailscaleIPs\": [\n"
        "        \"100.64.0.3\",\n"
        "        \"fd7a::3\"\n"
        "      ],\n"
        "      \"NodeKey\": \"nodekey:%064x\"\n"
        "    }\n"
        "  ],\n"
        "  \"State\": 7\n"
        "}\n",
        1, 3, 1, 2, 4, 5);
    CHECK_STR(out, want);
}

/* Head decodes as the reference's encoding/json (Go 1.27) decodes it into *[32]byte: an
 * element that is not a number from 0 to 255, or a Head that is not an array, fails every
 * lock command with Go's text; a short array is zero-padded. The texts come from that
 * decoder run on these statuses. */
static void head_values(void)
{
    static const struct {
        const char *head, *error;
    } bad[] = {
        {"[1,256]", "number 256 into .Head.1 of type uint8"},
        {"[-1]", "number -1 into .Head.0 of type uint8"},
        {"[null,1.5]", "number 1.5 into .Head.1 of type uint8"},
        {"[\"x\"]", "string into .Head.0 of type uint8"},
        {"[true]", "bool into .Head.0 of type uint8"},
        {"\"ab\"", "string into Go struct field .Head of type [32]uint8"},
        {"5", "number into Go struct field .Head of type [32]uint8"},
    };
    static char out[1024], want[512];
    char *json[] = {"status", "--json"};
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++) {
        status_len = fmt(status, sizeof status, "{\"Enabled\":true,\"Head\":%s}", bad[i].head);
        fmt(want, sizeof want,
            "failed to unmarshal JSON into *ipnstate.TailnetLockStatus: json: cannot unmarshal "
            "%s\n",
            bad[i].error);
        CHECK(run("status", out, sizeof out) == 1);
        CHECK_STR(out, want);
        CHECK(run("log", out, sizeof out) == 1);
        CHECK_STR(out, want);
    }
    status_len = fmt(status, sizeof status, "{\"Enabled\":true,\"Head\":[8,null]}");
    CHECK(run_args(2, json, out, sizeof out) == 0);
    CHECK(strstr(out, "\"Head\": \"BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\""));
}

/* hex.DecodeString checks every character: an even-length value whose only bad character
 * is the last fails with that character, as the reference prints it. */
static void disablement_hex(void)
{
    static char out[1024], key[80];
    char *args[] = {"init", key, "disablement:0g"};
    fmt(key, sizeof key, "tlpub:%064x", 1);
    status_len = fmt(status, sizeof status, "{\"Enabled\":false}");
    CHECK(run_args(3, args, out, sizeof out) == 1);
    CHECK_STR(out, "parsing disablement 2: encoding/hex: invalid byte: U+0067 'g'\n");
}

/* lock sign reads a file: argument to its end. A key followed by more than fits is refused,
 * and a pipe written in two parts is read whole, so the trailing text fails the key's size
 * as in the reference. Neither sends a request. */
static void sign_file_argument(void)
{
    static char out[1024], dir[256], path[256], arg[264], text[2048];
    char *args[] = {"sign", arg};
    struct lock_call none = {0};
    char key[80];
    fmt(key, sizeof key, "nodekey:%064x", 1);
    scratch_unused_file(dir, path, sizeof path, "unit_cli_lock.key");
    fmt(arg, sizeof arg, "file:%s", path);
    size_t n = fmt(text, sizeof text, "%s", key);
    memset(text + n, ' ', 1500);
    memcpy(text + n + 1500, "x", 2);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text) && !close(fd));
    CHECK(lock(&none, 2, args, out, sizeof out) == 1);
    fmt(text, sizeof text, "read %s: this client's limit of 1023 bytes was exceeded\n", path);
    CHECK_STR(out, text);

    unlink(path);
    CHECK(!mkfifo(path, 0600));
    pid_t writer = fork();
    CHECK(writer >= 0);
    if (!writer) {
        int w = open(path, O_WRONLY);
        CHECK(w >= 0 && write(w, key, strlen(key)) == (ssize_t)strlen(key));
        usleep(100 * 1000);
        CHECK(write(w, " extra\n", 7) == 7);
        _exit(0);
    }
    CHECK(lock(&none, 2, args, out, sizeof out) == 1);
    CHECK_STR(out, "decoding node-key: key hex has the wrong size, got 70 want 64\n");
    int code;
    CHECK(waitpid(writer, &code, 0) == writer && WIFEXITED(code) && !WEXITSTATUS(code));
    scratch_remove(dir);
}

/* revoke-keys sends the keys to revoke and the AUM to co-sign, and prints every byte of the
 * AUM the daemon returns, which a reference daemon may make larger than any AUM we build:
 * generating, and co-signing (twice). */
static void revoke_keys_large_aum(void)
{
    enum {
        BIG_AUM = 20 * 1024
    };
    static char big_aum[BIG_AUM], out[6 * BIG_AUM], want[2 * BIG_AUM + 64], key[80];
    for (unsigned i = 0; i < BIG_AUM; i++)
        big_aum[i] = (char)(i * 7 + 1);
    char *generate[] = {"revoke-keys", key}, *cosign[] = {"revoke-keys", "--cosign", "A10101"};
    fmt(key, sizeof key, "tlpub:%064x", 1);
    size_t n = fmt(want, sizeof want, "--cosign ");
    hex_encode_upper(want + n, (const uint8_t *)big_aum, BIG_AUM);
    memcpy(want + n + 2 * BIG_AUM, "\n", 2);
    struct lock_call call = {.request = "POST /localapi/v0/tka/generate-recovery-aum ",
                             .reply = big_aum,
                             .reply_len = BIG_AUM};
    CHECK(lock(&call, 2, generate, out, sizeof out) == 0);
    CHECK_STR(call.api.body,
              "{\"Keys\":[\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=\"],"
              "\"ForkFrom\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}");
    CHECK(strstr(out, want));
    call.request = "POST /localapi/v0/tka/cosign-recovery-aum ";
    CHECK(lock(&call, 3, cosign, out, sizeof out) == 0);
    /* The AUM as tka.AUM.Serialize writes it: MessageKind 1, and a null PrevAUMHash. */
    CHECK(call.api.body_len == 5 && !memcmp(call.api.body, "\xa2\x01\x01\x02\xf6", 5));
    CHECK(strstr(out, want));
    memcpy(want, "--finish", 8);
    CHECK(strstr(out, want));
}

int main(void)
{
    signed_node();
    filtered_peer_addresses();
    nested_signature();
    fail_closed();
    every_member_text();
    every_member_json();
    head_values();
    disablement_hex();
    sign_file_argument();
    revoke_keys_large_aum();
    return 0;
}
