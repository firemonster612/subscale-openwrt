/* Relay session paths the peer-relay scenario does not reach: refused allocations and the lines
 * they log, an eviction at a full table, a bind answered too late, and a client the endpoint
 * does not know. */
#include "base/key.h"
#include "base/log.h"
#include "relay_fixture.h"

static char logged[1024];
static size_t logged_len;
static void tap(const char *line, size_t n)
{
    if (logged_len + n < sizeof logged) {
        memcpy(logged + logged_len, line, n);
        logged_len += n;
        logged[logged_len] = 0;
    }
}
/* Whether line, with its newline, was logged since the last call. */
static bool logged_line(const char *line)
{
    char want[160];
    fmt(want, sizeof want, "%s\n", line);
    bool found = strstr(logged, want) != NULL;
    logged_len = 0;
    logged[0] = 0;
    return found;
}

/* Each refusal logs AllocateEndpoint's error under the reference's prefix. */
static void refusals(struct relay_test_client *a, struct relay_test_client *b)
{
    static const uint8_t zero[32], low_order[32] = {1};
    relay_session_start();
    CHECK(relay_test_request(a->pub, b->pub, 1) == -1);
    CHECK(logged_line("relayserver: error allocating endpoint: server not ready, retry after 3s"));
    relay_session_set_addrs(&relay_test_candidate, 1);
    CHECK(relay_test_request(a->pub, zero, 1) == -1);
    CHECK(logged_line("relayserver: error allocating endpoint: zero client disco key"));
    CHECK(relay_test_request(low_order, b->pub, 1) == -1);
    CHECK(logged_line("relayserver: error allocating endpoint: invalid client disco key"));
    CHECK(!relay_test_request(a->pub, b->pub, 1));
    struct disco_public server;
    memcpy(server.b, relay_test_resp.relay.server_key.b, sizeof server.b);
    char line[160], key[KEY_DISCO_SHORT_MAX];
    key_disco_short(key, &server);
    fmt(line, sizeof line,
        "relayserver: error allocating endpoint: client disco equals server disco: %s", key);
    CHECK(relay_test_request(server.b, b->pub, 1) == -1 && logged_line(line));
    relay_session_stop();
    CHECK(relay_test_request(a->pub, b->pub, 1) == -1);
    CHECK(logged_line("relayserver: error allocating endpoint: server closed"));
}

/* A full table evicts the oldest session of the node holding the most, and logs it. */
static void full_table(const struct relay_test_client *k, const struct relay_test_client *h)
{
    relay_test_fresh();
    for (size_t p = 0; p < RELAY_SESSIONS; p++)
        relay_test_fill(k, p, 0xa0);
    logged_line("");
    CHECK(!relay_test_request(h[0].pub, h[1].pub, 0x20) &&
          relay_test_resp.relay.vni == RELAY_SESSIONS + 1);
    CHECK(logged_line("relayserver: session limit reached, evicting endpoint vni=1 lamportID=1"));
    CHECK(!relay_test_has_vni(1) && relay_test_has_vni(2));
}

/* A challenge answered after the endpoint's bind lifetime, or after both MAC secrets rotated
 * past it, binds nothing. */
static void late_answers(struct relay_test_client *a, struct relay_test_client *b)
{
    uint8_t mac[32], newer[32];
    relay_test_fresh();
    uint32_t vni = relay_test_allocate(a, b);
    CHECK(!crypto_box_beforenm(a->shared, relay_test_resp.relay.server_key.b, a->priv));
    CHECK(!crypto_box_beforenm(b->shared, relay_test_resp.relay.server_key.b, b->priv));
    relay_test_challenge_for(a, b->pub, vni, 5, mac);
    relay_test_now += RELAY_MAC_ROTATION_MS;
    relay_test_challenge_for(b, a->pub, vni, 6, newer);
    relay_test_now += RELAY_MAC_ROTATION_MS;
    relay_test_challenge_for(b, a->pub, vni, 7, newer);
    relay_test_answer(a, &a->addr, b->pub, vni, 5, mac);
    CHECK(relay_test_has_vni(vni) && !relay_test_bound("192.0.2.10"));

    vni = relay_test_allocate(a, b);
    relay_test_challenge_for(a, b->pub, vni, 5, mac);
    relay_test_now += RELAY_BIND_LIFETIME_MS + 1;
    relay_session_gc(relay_test_now);
    relay_test_answer(a, &a->addr, b->pub, vni, 5, mac);
    CHECK(!relay_test_has_vni(vni) && !relay_test_bound("192.0.2.10"));
}

/* A third client that names either client of an endpoint gets no challenge, and its data is
 * not forwarded. */
static void unknown_client(struct relay_test_client *a, struct relay_test_client *b,
                           struct relay_test_client *c)
{
    size_t len;
    struct netaddr to;
    relay_test_fresh();
    uint32_t vni = relay_test_allocate(a, b);
    relay_test_bind_both(a, b, vni);
    CHECK(!crypto_box_beforenm(c->shared, relay_test_resp.relay.server_key.b, c->priv));
    CHECK(!relay_test_input(
        &c->addr, relay_test_bind_packet(c, DISCO_BIND_UDP_RELAY_ENDPOINT, vni, 5, b->pub, NULL),
        &len, &to));
    CHECK(!relay_test_input(
        &c->addr, relay_test_bind_packet(c, DISCO_BIND_UDP_RELAY_ENDPOINT, vni, 5, a->pub, NULL),
        &len, &to));
    CHECK(!relay_test_input(&c->addr, relay_test_data_packet(vni, 0xcc), &len, &to));
    CHECK(relay_test_input(&a->addr, relay_test_data_packet(vni, 0xaa), &len, &to) &&
          netaddr_equal(&to, &b->addr));
}

int main(void)
{
    static struct relay_test_client a, b, c, k[RELAY_SESSIONS + 1], h[2];
    for (size_t i = 0; i <= RELAY_SESSIONS; i++)
        relay_test_client_init(&k[i], (uint8_t)(100 + i), "192.0.2.30", (uint16_t)i);
    relay_test_client_init(&h[0], 4, "192.0.2.50", 5000);
    relay_test_client_init(&h[1], 5, "192.0.2.60", 6000);
    relay_test_client_init(&a, 1, "192.0.2.10", 1000);
    relay_test_client_init(&b, 2, "2001:db8::20", 2000);
    relay_test_client_init(&c, 3, "192.0.2.40", 4000);
    CHECK(!netaddr_parse(&relay_test_candidate, "192.0.2.1"));
    relay_test_candidate.port = 7777;
    log_printf_tap(tap);
    refusals(&a, &b);
    full_table(k, h);
    late_answers(&a, &b);
    unknown_client(&a, &b, &c);
    log_printf_tap(NULL);
    relay_session_stop();
    return 0;
}
