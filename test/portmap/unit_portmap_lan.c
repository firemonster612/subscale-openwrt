/* The IGD URL resolver, whose reference spreads over net/url and goupnp's URLField, and what
 * the mapper keeps from an SSDP reply (the portmap_ssdp op compares the parse itself). Both
 * read input from the LAN before any authentication. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "portmap/portmap_igd.h"
#include "portmap/portmap_internal.h"
#include <string.h>

static void test_urls(void)
{
    struct portmap_url root;
    CHECK(!portmap_root_url(&root, "http://10.0.0.1:5000/root.xml"));
    CHECK(!portmap_root_url(&root, "http://[fe80::1]:5000/root.xml"));
    CHECK(portmap_root_url(&root, "http://10.0.0.1/root.xml") == -1); /* no port: Go skips it */
    CHECK(portmap_root_url(&root, "http://[fe80::1]/root.xml") == -1);
    struct portmap_url base, url;
    CHECK(!portmap_url(&base, "http://10.0.0.1:5000/desc/root.xml?x=1#frag", NULL));
    CHECK_STR(base.host, "10.0.0.1:5000");
    CHECK_STR(base.path, "/desc/root.xml?x=1");
    CHECK_INT(base.addr.port, 5000);
    CHECK(!portmap_url(&url, "http://[fe80::1]/a/./b/../c", NULL));
    CHECK_STR(url.path, "/a/c");
    CHECK_INT(url.addr.port, 80);
    CHECK(!portmap_url(&url, "ctl/../ipc", &base));
    CHECK_STR(url.host, "10.0.0.1:5000");
    CHECK_STR(url.path, "/ipc");
    CHECK(!portmap_url(&url, "/a%2Fb", &base));
    CHECK_STR(url.path, "/a%2Fb");

    char long_url[400] = "http://10.0.0.1/";
    memset(long_url + 16, 'a', sizeof long_url - 17);
    const char *const rejected[] = {
        "",
        long_url,
        "http://gateway.local/root.xml",
        "https://10.0.0.1/root.xml",
        "http://10.0.0.1:0/",
        "http://10.0.0.1:65536/",
        "http://10.0.0.1:80x/",
        "http://[fe80::1/",
        "http:///root.xml",
        "http://10.0.0.1/a b",
        "http://10.0.0.1/a\\b",
        "http://10.0.0.1/a\"b",
        "http://10.0.0.1/%zz",
        "http://10.0.0.1/%4",
        "http://10.0.0.1/\x7f",
        "http://10.0.0.1#frag",
        "relative/without/base",
    };
    for (size_t i = 0; i < sizeof rejected / sizeof *rejected; i++)
        CHECK_ROW(rejected[i], portmap_url(&url, rejected[i], NULL) == -1);
    static const char *const rejected_relative[] = {"//10.0.0.2/ctl", "ftp://10.0.0.1/ctl"};
    for (size_t i = 0; i < 2; i++)
        CHECK_ROW(rejected_relative[i], portmap_url(&url, rejected_relative[i], &base) == -1);
}

static struct portmap_state state;

/* The discovery state after reply arrives at a fresh mapper: whether it saw UPnP, and how
 * many metas it keeps. */
static unsigned ssdp(const char *reply)
{
    memset(&state, 0, sizeof state);
    struct portmap_meta m;
    if (!portmap_ssdp_parse((const uint8_t *)reply, strlen(reply), &m))
        portmap_ssdp(&state, &m, (const uint8_t *)reply, strlen(reply));
    return (state.probe.protocols & PORTMAP_UPNP ? 10 : 0) + state.nmeta;
}

#define IGD_USN "uuid:1::urn:schemas-upnp-org:device:InternetGatewayDevice:1"

/* Go's probe counts UPnP for any reply that parses as an HTTP response and mentions an IGD
 * anywhere (portmapper.go's probe loop, upnp.go's parseUPnPDiscoResponse), and keeps it as a
 * meta; the mapping attempt skips a Location it cannot fetch. */
static void test_ssdp_replies(void)
{
    CHECK_INT(ssdp("HTTP/1.1 200 OK\r\nLOCATION: http://10.0.0.1:5000/root.xml\r\n"
                   "SERVER: Linux UPnP/1.0\r\nUSN: " IGD_USN "\r\n\r\n"),
              11);
    CHECK_STR(state.upnp.metas[0].location, "http://10.0.0.1:5000/root.xml");
    CHECK_STR(state.upnp.metas[0].server, "Linux UPnP/1.0");

    static const char *const seen[] = {
        "HTTP/1.1 200 OK\r\nLOCATION: http://router.lan:5000/rootDesc.xml\r\nUSN: " IGD_USN
        "\r\n\r\n",
        "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: "
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:1\r\nEXT:\r\n"
        "LOCATION: http://10.0.0.1:5000/rootDesc.xml\r\n\r\n",
        "HTTP/1.1 404 Not Found\r\nLOCATION: http://10.0.0.1/r.xml\r\nUSN: " IGD_USN "\r\n\r\n",
        "HTTP/1.1 200 OK\r\nUSN: " IGD_USN "\r\n\r\n",
        "HTTP/1.1 200 OK\r\nLOCATION: ftp://10.0.0.1/r.xml\r\nUSN: " IGD_USN "\r\n\r\n",
    };
    for (size_t i = 0; i < sizeof seen / sizeof *seen; i++)
        CHECK_ROW(seen[i], ssdp(seen[i]) == 11);

    static const char *const ignored[] = {
        "",
        "HTTP/1.1 200 OK\r\nLOCATION: http://10.0.0.1/r.xml\r\nUSN: "
        "uuid:1::upnp:rootdevice\r\n\r\n",
        "HTTP/1.1 200 OK\r\nLOCATION: http://10.0.0.1/r.xml\r\nLOCATION: http://10.0.0.2/r.xml\r\n"
        "USN: " IGD_USN "\r\n\r\n",
        "HTTP/1.1 200 OK\r\nLOCATION: http://10.0.0.1/r.xml\r\nUSN: " IGD_USN "\r\n",
        "NOTIFY * HTTP/1.1\r\nLOCATION: http://10.0.0.1/r.xml\r\nUSN: " IGD_USN "\r\n\r\n",
        "\x00\x80\xff\r\n\r\n",
    };
    for (size_t i = 0; i < sizeof ignored / sizeof *ignored; i++)
        CHECK_ROW(ignored[i], ssdp(ignored[i]) == 0);
}

int main(void)
{
    test_urls();
    test_ssdp_replies();
    return 0;
}
