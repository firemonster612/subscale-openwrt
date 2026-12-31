/* The LocalAPI request head sent by debug portmap, and its error for a failed status. */
#define _GNU_SOURCE
#include "cli_request_fixture.h"

int main(void)
{
    cli_request_run("rq-portmap", CLI_REQUEST_ARGS("debug", "portmap"),
                    CLI_REQUEST_SEQ(CLI_REQUEST_X(
                        "GET /localapi/v0/debug-portmap?duration=5s&log_http=false"
                        "&type= HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP CLI_REQUEST_EMPTY,
                        CLI_REQUEST_REPLY("200 OK", 0))),
                    0, "");
    cli_request_run("rq-portmap-error", CLI_REQUEST_ARGS("debug", "portmap"),
                    CLI_REQUEST_SEQ(CLI_REQUEST_X("GET /localapi/v0/debug-portmap?",
                                                  "HTTP/1.1 500 Internal Server Error\r\n"
                                                  "Content-Length: 5\r\n\r\nboom\n")),
                    1, "HTTP 500 Internal Server Error: boom\n\n");
    return 0;
}
