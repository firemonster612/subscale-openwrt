/* Verify SSH grants survive unrelated netmaps and revoke on policy narrowing. */
#include "../netmap/netmap_fixture.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "crypto/crypto.h"
#include "engine/engine.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_policy.h"
#include "ssh/ssh_server.h"
#include "ssh_fixture.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static struct netmap map;
static uint8_t arena[65536];
static struct ssh_conn conn;
static struct ssh_test_client client;
static void policy(const char *action, const char *user)
{
    char json[2048];
    int n = fmt(json, sizeof json,
                "{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":2,\"StableID\":\"n2\","
                "\"Addresses\":[\"100.64.0.2/32\"]}],\"SSHPolicy\":{\"rules\":[{"
                "\"principals\":[{\"any\":true}],\"sshUsers\":{\"session-user\":\"%s\"},"
                "\"action\":%s}]}}",
                user, action);
    CHECK(n > 0 && n < (int)sizeof json);
    netmap_apply(&map, json, (size_t)n);
    const struct ipn_prefs prefs = {.run_ssh = 1};
    ssh_server_reconfig(&map, &prefs);
}
/* A connection the policy in force let in as session-user. */
static void grant(void)
{
    ssh_test_authed(&conn, &client, "session-user");
    CHECK(ssh_access_recheck(&conn));
}
/* A connection let in after holdAndDelegate, its grant latched from the held action. A real
 * client waits for control's next action (control_noise_get), which this unit cannot answer,
 * so the grant is latched and authentication marked done here. */
static void held_grant(void)
{
    ssh_test_ready(&conn, &client);
    memcpy(conn.user, "session-user", 13);
    struct ssh_policy_result granted;
    CHECK(!ssh_access_evaluate(&conn, conn.user, &granted));
    CHECK(granted.outcome == SSH_POLICY_MATCH);
    CHECK(!ssh_access_latch(&conn, &granted));
    conn.auth = SSH_AUTH_DONE;
    CHECK(ssh_access_recheck(&conn));
}
static void publickey_request(int signed_request, int valid)
{
    const uint8_t seed[32] = {23, 8};
    uint8_t key[64], pub[32], request[512];
    struct ssh_writer k = {key, 0, sizeof key}, w = {request, 0, sizeof request};
    crypto_ed25519_pubkey(pub, seed);
    CHECK(!ssh_conn_text(&k, "ssh-ed25519"));
    CHECK(!ssh_wire_put_string(&k, (struct ssh_slice){pub, sizeof pub}));
    CHECK(!ssh_conn_text(&w, "session-user") && !ssh_conn_text(&w, "ssh-connection") &&
          !ssh_conn_text(&w, "publickey"));
    w.p[w.n++] = (uint8_t)signed_request;
    CHECK(!ssh_conn_text(&w, "ssh-ed25519"));
    CHECK(!ssh_wire_put_string(&w, (struct ssh_slice){key, k.n}));
    if (signed_request) {
        uint8_t data[512], sig[64], blob[96];
        struct ssh_writer d = {data, 0, sizeof data}, s = {blob, 0, sizeof blob};
        CHECK(!ssh_wire_put_string(&d, (struct ssh_slice){conn.session, sizeof conn.session}));
        d.p[d.n++] = SSH_MSG_USERAUTH_REQUEST;
        memcpy(d.p + d.n, w.p, w.n);
        crypto_ed25519_sign(sig, data, d.n + w.n, seed);
        if (!valid)
            sig[0] ^= 1;
        CHECK(!ssh_conn_text(&s, "ssh-ed25519"));
        CHECK(!ssh_wire_put_string(&s, (struct ssh_slice){sig, sizeof sig}));
        CHECK(!ssh_wire_put_string(&w, (struct ssh_slice){blob, s.n}));
    }
    int result = ssh_test_packet(&conn, SSH_MSG_USERAUTH_REQUEST, &w);
    CHECK(valid ? result == 0 : result == -1);
}
static void publickey(void)
{
    policy("{\"accept\":true,\"message\":\"key auth\"}", "root");
    for (int valid = 0; valid <= 1; valid++) {
        ssh_test_ready(&conn, &client);
        uint8_t data[64];
        struct ssh_writer w = {data, 0, sizeof data};
        CHECK(!ssh_conn_text(&w, "ssh-userauth"));
        CHECK(!ssh_test_packet(&conn, SSH_MSG_SERVICE_REQUEST, &w));
        ssh_test_expect(&conn, &client, SSH_MSG_SERVICE_ACCEPT);
        publickey_request(0, 1);
        ssh_test_expect(&conn, &client, SSH_MSG_USERAUTH_BANNER);
        ssh_test_expect(&conn, &client, SSH_MSG_USERAUTH_PK_OK);
        CHECK(conn.auth == SSH_AUTH_REQUESTS);
        publickey_request(1, valid);
        if (valid)
            ssh_test_expect(&conn, &client, SSH_MSG_USERAUTH_SUCCESS);
        CHECK((conn.auth == SSH_AUTH_DONE) == valid);
    }
}
/* WhoIs (ssh/tailssh/tailssh.go:807) matches node addresses only: a Tailscale IP
 * that only the selected exit node's default route covers is nobody. */
static void routed_source(void)
{
    static const struct engine_cb cb;
    CHECK(!engine_init(NULL, 0, &cb));
    struct node_private priv = {{1}};
    uint8_t pub[32], peer_priv[32] = {8, 7}, peer_pub[32];
    crypto_x25519_base(pub, priv.b);
    crypto_x25519_base(peer_pub, peer_priv);
    char key[65], peer_key[65], json[1024];
    hex_encode(key, pub, 32);
    hex_encode(peer_key, peer_pub, 32);
    int n =
        fmt(json, sizeof json,
            "{\"Node\":{\"ID\":1,\"Key\":\"nodekey:%s\",\"Addresses\":[\"100.64.0.1/32\"]},"
            "\"Peers\":[{\"ID\":2,\"StableID\":\"n2\",\"Key\":\"nodekey:%s\",\"HomeDERP\":1,"
            "\"DiscoKey\":\"discokey:"
            "0101010101010101010101010101010101010101010101010101010101010101\","
            "\"Addresses\":[\"100.64.0.2/32\"],\"AllowedIPs\":[\"100.64.0.2/32\",\"0.0.0.0/0\"]}],"
            "\"SSHPolicy\":{\"rules\":[{\"principals\":[{\"any\":true}],"
            "\"sshUsers\":{\"session-user\":\"root\"},\"action\":{\"accept\":true}}]}}",
            key, peer_key);
    CHECK(n > 0 && n < (int)sizeof json);
    netmap_apply(&map, json, (size_t)n);
    const struct ipn_prefs prefs = {.run_ssh = 1, .exit_node_id = "n2"};
    engine_reconfig(&map, &priv, &prefs);
    ssh_server_reconfig(&map, &prefs);
    struct netaddr routed = ssh_test_peer;
    routed.ip[3] = 9;
    ssh_conn_reset(&conn, &routed, &ssh_test_self);
    CHECK(engine_peer_for_ip(&map, &routed)); /* the exit node routes it */
    struct ssh_policy_result result;
    CHECK(ssh_access_evaluate(&conn, "session-user", &result) < 0);
    ssh_conn_reset(&conn, &ssh_test_peer, &ssh_test_self);
    CHECK(!ssh_access_evaluate(&conn, "session-user", &result));
    CHECK(result.outcome == SSH_POLICY_MATCH);
    ssh_server_reconfig(NULL, NULL);
    engine_close();
}
int main(void)
{
    CHECK(!loop_init());
    conn_init("lo");
    ssh_server_init("", "mem:");
    netmap_init(&map, arena, sizeof arena);
    policy("{\"accept\":true}", "root");
    grant();
    policy("{\"accept\":true,\"message\":\"new welcome\"}", "root");
    CHECK(ssh_access_recheck(&conn));
    policy("{\"holdAndDelegate\":\"https://control.test/check\"}", "root");
    CHECK(!ssh_access_recheck(&conn));
    policy("{\"accept\":true}", "root");
    grant();
    policy("{\"accept\":true,\"sessionDuration\":1000000000}", "root");
    CHECK(!ssh_access_recheck(&conn));
    policy("{\"accept\":true}", "root");
    grant();
    policy("{\"accept\":true}", "nobody");
    CHECK(!ssh_access_recheck(&conn));
    policy("{\"holdAndDelegate\":\"https://control.test/check\"}", "root");
    held_grant();
    policy("{\"reject\":true}", "root");
    CHECK(!ssh_access_recheck(&conn));
    publickey();
    ssh_server_reconfig(NULL, NULL);
    routed_source();
    return 0;
}
