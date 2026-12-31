/* The LocalAPI request heads sent by bugreport. */
#define _GNU_SOURCE
#include "cli_request_fixture.h"

int main(void)
{
    cli_request_empty_stdin();
    cli_request_run("rq-bugreport", CLI_REQUEST_ARGS("bugreport"),
                    CLI_REQUEST_SEQ(CLI_REQUEST_X(
                        "POST /localapi/v0/bugreport?note=&diagnose=false&record=false "
                        "HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP CLI_REQUEST_EMPTY,
                        cli_request_ok_empty)),
                    0, "{}");
    cli_request_run(
        "rq-record", CLI_REQUEST_ARGS("bugreport", "--record"),
        CLI_REQUEST_SEQ(CLI_REQUEST_X(
            "POST /localapi/v0/bugreport?note=&diagnose=false&record=true "
            "HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP "Transfer-Encoding: chunked\r\n\r\n",
            cli_request_ok_empty)),
        0,
        "Recording started; please reproduce your issue and then press Enter...\n{}Please provide "
        "both bugreport markers above to the support team or GitHub issue.\n");
    return 0;
}
