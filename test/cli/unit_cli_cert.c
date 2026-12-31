/* cert's usage hint names the tailnet's certificate domains with Go's %q, not their JSON. */
#define _GNU_SOURCE
#include "cli_request_fixture.h"

#define STATUS_HEAD \
    "GET /localapi/v0/status?peers=false HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP \
        CLI_REQUEST_EMPTY
#define USAGE "Usage: tailscale cert [flags] <domain>\n"

int main(void)
{
    /* encoding/json writes < and & as < and &; %q writes them as they are. */
    cli_request_run("cert-one", CLI_REQUEST_ARGS("cert"),
                    CLI_REQUEST_SEQ(CLI_REQUEST_X(
                        STATUS_HEAD,
                        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
                        "{\"BackendState\":\"Running\",\"CertDomains\":[\"a\\u003cb.ts.net\"]}")),
                    1, USAGE "For domain, use \"a<b.ts.net\".\n\n");
    cli_request_run(
        "cert-two", CLI_REQUEST_ARGS("cert"),
        CLI_REQUEST_SEQ(CLI_REQUEST_X(STATUS_HEAD,
                                      "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
                                      "{\"BackendState\":\"Running\",\"CertDomains\":[\"a.ts.net\","
                                      "\"x\\u0026y\\u007f.ts.net\"]}")),
        1, USAGE "Valid domain options: [\"a.ts.net\" \"x&y\\x7f.ts.net\"].\n\n");
    cli_request_run(
        "cert-none", CLI_REQUEST_ARGS("cert"),
        CLI_REQUEST_SEQ(CLI_REQUEST_X(STATUS_HEAD,
                                      "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
                                      "{\"BackendState\":\"Running\",\"CertDomains\":null}")),
        1, USAGE "HTTPS cert support is not enabled/configured for your tailnet.\n\n");
    return 0;
}
