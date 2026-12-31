/* Where uploads go for each log target: the server the reference would send to, a kept
 * target that fails without sending anywhere, or the default after the reference's reason. */
#include "../support/check.h"
#include "logtail/logtail_internal.h"
#include <stdio.h>
#include <string.h>

static const char id[] = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
static struct logtail_url u;
static char why[256];

/* A kept target uploads to host:port with this Host header and path prefix. */
static void sends(const char *target, int secure, const char *host, unsigned port,
                  const char *authority, const char *prefix)
{
    char path[LOGTAIL_PATH_MAX];
    fmt(path, sizeof path, "%s/c/tailnode.log.tailscale.io/%s", prefix, id);
    CHECK(!logtail_url_parse(&u, target, id, why, sizeof why));
    CHECK(!*u.unusable && u.secure == secure && u.port == port);
    CHECK(!strcmp(u.host, host) && !strcmp(u.authority, authority) && !strcmp(u.path, path));
}
/* A kept target our client cannot send to: no host to connect to, and the reason. */
static void fails(const char *target, const char *reason)
{
    CHECK(!logtail_url_parse(&u, target, id, why, sizeof why));
    CHECK(!strcmp(u.unusable, reason) && !*u.host);
}
/* A target the reference drops for log.tailscale.com, with its reason. */
static void falls_back(const char *target, const char *reason)
{
    CHECK(logtail_url_parse(&u, target, id, why, sizeof why) == -1);
    CHECK_STR(why, reason);
}

int main(void)
{
    sends("https://log.tailscale.com", 1, "log.tailscale.com", 443, "log.tailscale.com", "");
    sends("http://10.99.0.1:4567", 0, "10.99.0.1", 4567, "10.99.0.1:4567", "");
    sends("http://[fd00::1]:80/logs/", 0, "fd00::1", 80, "[fd00::1]:80", "/logs/");
    /* url.Parse lowercases the scheme, and an empty port is the scheme's. */
    sends("HTTPS://logs.corp", 1, "logs.corp", 443, "logs.corp", "");
    sends("Http://logs.corp:/x", 0, "logs.corp", 80, "logs.corp", "/x");
    sends("https://[fd00::1]:", 1, "fd00::1", 443, "[fd00::1]", "");

    /* Kept by the reference, so never sent to the default either. */
    fails("ftp://logs.corp", "unsupported protocol scheme \"ftp\"");
    fails("FTP://logs.corp", "unsupported protocol scheme \"ftp\"");
    fails("//logs.corp", "unsupported protocol scheme \"\"");
    fails("https://user:pw@logs.corp", "log target user info is not supported");
    fails("https://logs.corp?a=b", "log target query or fragment is not supported");
    fails("https://logs.corp:0", "log target port is out of range");
    fails("https://logs.corp:70000", "log target port is out of range");

    falls_back("logs.corp", "missing host");
    falls_back("https://", "missing host");
    falls_back("https:logs.corp", "missing host");
    falls_back("https://user@", "missing host");
    falls_back("https://logs.corp:abc",
               "parse \"https://logs.corp:abc\": invalid port \":abc\" "
               "after host");
    falls_back("https://logs corp",
               "parse \"https://logs corp\": invalid character \" \" in "
               "host name");
    falls_back("https://[fd00::1", "parse \"https://[fd00::1\": missing ']' in host");
    falls_back("://logs.corp", "parse \"://logs.corp\": missing protocol scheme");
    falls_back("logs.corp:80/x", "missing host"); /* scheme "logs.corp", opaque "80/x" */
    falls_back("1logs:80", "parse \"1logs:80\": first path segment in URL cannot contain colon");
    falls_back("https://a\tb", "parse \"https://a\tb\": net/url: invalid control character in URL");
    return 0;
}
