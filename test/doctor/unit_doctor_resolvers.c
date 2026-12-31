/* The doctor's dns-resolvers check on a fixed netmap: the lines Go's %v prints for each
 * resolver on a Tailscale address, DOCTOR_STEP_LINES resolvers a step. */
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "doctor/doctor.h"
#include "doctor/doctor_internal.h"
#include "netmap/netmap.h"
#include <string.h>

static char lines[4][160];
static unsigned count;

static void line(void *ctx, const char *text)
{
    (void)ctx;
    if (strncmp(text, "dns-resolvers: ", 15))
        return; /* another check's line, in a whole run */
    CHECK(count < sizeof lines / sizeof lines[0] && strlen(text) < sizeof lines[0]);
    strcpy(lines[count++], text);
}
/* A whole run whose netmap loses its DNS config between the resolvers check's two steps still
 * reports the fallback resolvers from the first. */
static void check_dns_lost_midway(const struct netmap *map)
{
    count = 0;
    CHECK(doctor_start(line, NULL) == DOCTOR_STARTED);
    while (!count)
        CHECK(doctor_step(map) == DOCTOR_MORE); /* up to the resolvers' first step */
    CHECK(doctor_step(NULL) == DOCTOR_MORE);
    while (doctor_step(map) == DOCTOR_MORE) {
    }
    CHECK(count == 2);
    CHECK_STR(lines[1],
              "dns-resolvers: fallback resolver 0 is a Tailscale address: "
              "&{100.64.0.9:5353 [] true}");
}
int main(void)
{
    static const char json[] =
        "{\"Node\":{\"Name\":\"node1.tail.test.\"},\"DNSConfig\":{\"Resolvers\":["
        "{\"Addr\":\"100.100.0.5\"},{\"Addr\":\"8.8.8.8\"},{\"Addr\":\"https://dns.example/q\"},"
        "{\"Addr\":\"1.1.1.1\"},{\"Addr\":\"1.0.0.1\"},{\"Addr\":\"9.9.9.9\"},"
        "{\"Addr\":\"8.8.4.4\"},{\"Addr\":\"[2001:db8::1]:53\"},"
        "{\"Addr\":\"[fd7a:115c:a1e0::5]:53\",\"BootstrapResolution\":[\"1.2.3.4\",\"::1\"]}],"
        "\"FallbackResolvers\":[{\"Addr\":\"100.64.0.9:5353\",\"UseWithExitNode\":true}]}}";
    static uint8_t arena[8192];
    static struct netmap map;
    netmap_fixture(&map, arena, sizeof arena, json, sizeof json - 1);
    const struct nm_dns *dns = netmap_at(&map, netmap_state(&map)->dns);
    CHECK(dns);
    struct doctor_log l = {line, NULL, "dns-resolvers: "};
    unsigned next = 0;
    CHECK(doctor_resolvers_step(&l, &map, dns->resolvers, "resolver", &next) == DOCTOR_MORE);
    CHECK(next == DOCTOR_STEP_LINES && count == 1);
    CHECK(doctor_resolvers_step(&l, &map, dns->resolvers, "resolver", &next) == DOCTOR_DONE);
    CHECK(!next && count == 2);
    CHECK(doctor_resolvers_step(&l, &map, dns->fallback, "fallback resolver", &next) ==
          DOCTOR_DONE);
    CHECK(count == 3);
    CHECK_STR(lines[0],
              "dns-resolvers: resolver 0 is a Tailscale address: &{100.100.0.5 [] false}");
    CHECK_STR(lines[1],
              "dns-resolvers: resolver 8 is a Tailscale address: "
              "&{[fd7a:115c:a1e0::5]:53 [1.2.3.4 ::1] false}");
    CHECK_STR(lines[2],
              "dns-resolvers: fallback resolver 0 is a Tailscale address: "
              "&{100.64.0.9:5353 [] true}");
    check_dns_lost_midway(&map);
    return 0;
}
