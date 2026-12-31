/* The XML an IGD sends the port mapper before any authentication: device descriptions and
 * SOAP replies, well-formed and malformed. The portmap_igd_root and portmap_igd_soap oracle
 * ops compare these with goupnp on generated replies; these cases pin the bounds. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "portmap/portmap_internal.h"
#include <string.h>

static struct portmap_device device;
static char doc[PORTMAP_XML_MAX + 1];

/* Parse text as the description fetched from http://10.0.0.1:5000/desc/root.xml. */
static int root(const char *text)
{
    struct portmap_url location;
    CHECK(!portmap_url(&location, "http://10.0.0.1:5000/desc/root.xml", NULL));
    size_t n = strlen(text);
    memcpy(doc, text, n + 1);
    return portmap_igd_root(doc, n, &location, &device);
}
static unsigned services(void)
{
    return device.n;
}
static const struct portmap_service *service(unsigned i)
{
    return &device.services[i];
}
static const char *friendly(void)
{
    return device.friendly;
}
/* Parse text as the reply to SOAP action, its result in out. */
static int soap(unsigned action, const char *text, char *out, size_t cap)
{
    size_t n = strlen(text);
    memcpy(doc, text, n + 1);
    return portmap_igd_soap(doc, n, action, out, cap);
}

#define SERVICE(type, control) \
    "<service><serviceType>" type "</serviceType><controlURL>" control "</controlURL></service>"
#define DEVICE(body) \
    "<?xml version=\"1.0\"?><root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device>" \
    "<friendlyName>Gate &amp; Way&#33;</friendlyName><manufacturer>ACME</manufacturer>" body \
    "</device></root>"
#define PPP1 "urn:schemas-upnp-org:service:WANPPPConnection:1"
#define IP1 "urn:schemas-upnp-org:service:WANIPConnection:1"

static void test_description(void)
{
    CHECK_INT(root(DEVICE("<serviceList>" SERVICE(PPP1, "ppp")
                              SERVICE("urn:schemas-upnp-org:service:Layer3Forwarding:1", "l3")
                                  SERVICE(IP1, "/ip") "</serviceList>")),
              0);
    CHECK_INT(services(), 2);
    CHECK_STR(service(0)->type, IP1); /* preference order, not document order */
    CHECK_STR(service(0)->url.path, "/ip");
    CHECK_STR(service(1)->type, PPP1);
    CHECK_STR(service(1)->url.path, "/ppp"); /* goupnp roots relative fields */
    CHECK_STR(service(1)->url.host, "10.0.0.1:5000");
    CHECK_STR(friendly(), "Gate & Way!");
}

static void test_url_base_and_prefixes(void)
{
    CHECK_INT(root("\xef\xbb\xbf<d:root xmlns:d=\"urn:schemas-upnp-org:device-1-0\">"
                   "<d:URLBase>http://10.0.0.1:6000/base/</d:URLBase><d:device><d:serviceList>"
                   "<d:service><d:serviceType>" IP1 "</d:serviceType>"
                   "<d:controlURL><![CDATA[ctl]]></d:controlURL></d:service>"
                   "</d:serviceList></d:device><!-- trailing comment --></d:root>\n"),
              0);
    CHECK_INT(services(), 1);
    CHECK_STR(service(0)->type, IP1);
    CHECK_STR(service(0)->url.host, "10.0.0.1:6000");
    CHECK_STR(service(0)->url.path, "/ctl");
}

static void test_malformed_descriptions(void)
{
    static const char *const rejected[] = {
        "",
        DEVICE(SERVICE(IP1, "/ip")) "<root/>",
        "text" DEVICE(SERVICE(IP1, "/ip")),
        "<root><device>" SERVICE(IP1, "/ip") "</device>",
        "<root><device>" SERVICE(IP1, "/ip") "</root></device>",
        "<!DOCTYPE root [<!ENTITY x \"y\">]>" DEVICE(SERVICE(IP1, "/ip")),
        DEVICE("<friendlyName>&x;</friendlyName>" SERVICE(IP1, "/ip")),
        DEVICE("<x a=\"1\" a=\"2\"/>" SERVICE(IP1, "/ip")),
        DEVICE("<x a=1/>" SERVICE(IP1, "/ip")),
        DEVICE("<serviceList>" SERVICE(IP1, "/ip<b/>") "</serviceList>"),
        DEVICE("<service><serviceType>" IP1 "</serviceType><serviceType>" IP1
               "</serviceType><controlURL>/ip</controlURL></service>"),
        DEVICE(SERVICE(IP1, "")),
        DEVICE(SERVICE(" " IP1 "\n", "/ip")), /* Go matches the type as written */
        DEVICE(SERVICE(IP1, " /ip")),
        DEVICE("<service><serviceType>" IP1 "</serviceType></service>"),
        DEVICE(SERVICE("urn:schemas-upnp-org:service:Layer3Forwarding:1", "/l3")),
        DEVICE(SERVICE(IP1, "/ip") SERVICE(IP1, "/ip") SERVICE(IP1, "/ip") SERVICE(IP1, "/ip")
                   SERVICE(IP1, "/ip") SERVICE(IP1, "/ip") SERVICE(IP1, "/ip") SERVICE(IP1, "/ip")
                       SERVICE(IP1, "/ip")),
        DEVICE("<!-- a -- b -->" SERVICE(IP1, "/ip")),
        DEVICE(SERVICE(IP1, "ftp://10.0.0.1/ip")),
        DEVICE("<friendlyName>\xc0\xaf</friendlyName>" SERVICE(IP1, "/ip")),
        DEVICE("<friendlyName>\x01</friendlyName>" SERVICE(IP1, "/ip")),
        "<?xml version=\"1.1\"?>" DEVICE(SERVICE(IP1, "/ip")),
        " <?xml version=\"1.0\"?><root><device>" SERVICE(IP1, "/ip") "</device></root>",
        "<Envelope><device>" SERVICE(IP1, "/ip") "</device></Envelope>",
        "<![CDATA[x]]>" DEVICE(SERVICE(IP1, "/ip")),
        DEVICE("<service>" SERVICE(IP1, "/ip") "</service>"),
    };
    for (size_t i = 0; i < sizeof rejected / sizeof *rejected; i++)
        CHECK_ROW(rejected[i], root(rejected[i]) == -1);
}

static int description_at_depth(unsigned depth)
{
    char deep[1024] = "<root>";
    unsigned containers = depth - 3; /* root, service, and its fields */
    for (unsigned i = 0; i < containers; i++)
        strcat(deep, "<a>");
    strcat(deep, SERVICE(IP1, "/ip"));
    for (unsigned i = 0; i < containers; i++)
        strcat(deep, "</a>");
    strcat(deep, "</root>");
    return root(deep);
}

#define ENVELOPE(body) \
    "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">" \
    "<s:Body>" body "</s:Body></s:Envelope>"

static void test_soap_replies(void)
{
    char out[64];
    CHECK_INT(soap(PORTMAP_IP,
                   ENVELOPE("<u:GetExternalIPAddressResponse xmlns:u=\"" IP1 "\">"
                            "<NewExternalIPAddress>\n 1.2.3.4 \n</NewExternalIPAddress>"
                            "</u:GetExternalIPAddressResponse>"),
                   out, sizeof out),
              0);
    CHECK_STR(out, "\n 1.2.3.4 \n"); /* as Go reads it, so the address does not parse */
    CHECK_INT(soap(PORTMAP_ADD,
                   ENVELOPE("<u:AddAnyPortMappingResponse><NewReservedPort>4242</NewReservedPort>"
                            "</u:AddAnyPortMappingResponse>"),
                   out, sizeof out),
              0);
    CHECK_STR(out, "4242");
    CHECK_INT(soap(PORTMAP_DELETE, ENVELOPE("<u:DeletePortMappingResponse/>"), out, sizeof out), 0);
    CHECK_STR(out, "");
    CHECK_INT(soap(PORTMAP_ADD,
                   ENVELOPE("<s:Fault><detail><UPnPError><errorCode>725</errorCode>"
                            "</UPnPError></detail></s:Fault>"),
                   out, sizeof out),
              1);
    CHECK_STR(out, "725");
}

static void test_malformed_soap_replies(void)
{
    static const struct {
        unsigned action;
        const char *doc;
    } rejected[] = {
        {PORTMAP_IP, ENVELOPE("<u:GetStatusInfoResponse/>")},
        {PORTMAP_IP, ENVELOPE("<s:Fault><faultstring>x</faultstring></s:Fault>")},
        /* goupnp's getUPnPErrorCode reads errorCode only from detail's first element,
         * UPnPError; anywhere else the add fails, with no permanent retry. */
        {PORTMAP_ADD,
         ENVELOPE("<s:Fault><detail><Other><errorCode>725</errorCode></Other></detail></s:Fault>")},
        {PORTMAP_ADD,
         ENVELOPE("<s:Fault><detail><x/><UPnPError><errorCode>725</errorCode>"
                  "</UPnPError></detail></s:Fault>")},
        {PORTMAP_ADD, ENVELOPE("<s:Fault><errorCode>725</errorCode></s:Fault>")},
        {PORTMAP_ADD,
         ENVELOPE("<s:Fault><detail><UPnPError><x><errorCode>725</errorCode></x>"
                  "</UPnPError></detail></s:Fault>")},
        {PORTMAP_IP, ENVELOPE("<u:GetExternalIPAddressResponse/>") "<s:Body/>"},
        {PORTMAP_IP, "<s:Envelope><s:Header/></s:Envelope>"},
        {PORTMAP_IP,
         ENVELOPE("<u:GetExternalIPAddressResponse/><u:GetExternalIPAddressResponse/>")},
        {PORTMAP_IP,
         ENVELOPE("<u:GetExternalIPAddressResponse><NewExternalIPAddress>1</"
                  "NewExternalIPAddress><NewExternalIPAddress>2</NewExternalIPAddress>"
                  "</u:GetExternalIPAddressResponse>")},
        {PORTMAP_IP, "<root>" ENVELOPE("<u:GetExternalIPAddressResponse/>") "</root>"},
        {PORTMAP_STATUS,
         ENVELOPE("<u:GetStatusInfoResponse><NewConnectionStatus>"
                  "0123456789012345678901234567890123456789012345678901234567890123"
                  "</NewConnectionStatus></u:GetStatusInfoResponse>")},
    };
    for (size_t i = 0; i < sizeof rejected / sizeof *rejected; i++) {
        char out[64];
        CHECK_ROW(rejected[i].doc,
                  soap(rejected[i].action, rejected[i].doc, out, sizeof out) == -1);
    }
}

int main(void)
{
    test_description();
    test_url_base_and_prefixes();
    test_malformed_descriptions();
    CHECK_ROW("32 levels", description_at_depth(32) == 0);
    CHECK_ROW("33 levels", description_at_depth(33) == -1);
    test_soap_replies();
    test_malformed_soap_replies();
    return 0;
}
