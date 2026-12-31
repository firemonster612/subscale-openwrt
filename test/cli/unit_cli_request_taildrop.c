/* The LocalAPI request heads sent by Taildrop commands. */
#define _GNU_SOURCE
#include "cli_request_fixture.h"

#define STATUS_REQUEST "GET /localapi/v0/status HTTP/1.1\r\n"
#define STATUS_EXCHANGE \
    CLI_REQUEST_X(STATUS_REQUEST CLI_REQUEST_HOST CLI_REQUEST_CAP CLI_REQUEST_EMPTY, status)
#define WATCH_EXCHANGE \
    CLI_REQUEST_X( \
        "GET /localapi/v0/watch-ipn-bus?mask=4160 HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP \
            CLI_REQUEST_EMPTY, \
        CLI_REQUEST_REPLY("200 OK", 0))

static const char status[] = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
                             "{\"Self\":{},\"MagicDNSSuffix\":\"ts.net\",\"Peer\":{\"nodekey:b\":"
                             "{\"ID\":\"s1\",\"DNSName\":\"b.ts.net.\",\"Online\":true,"
                             "\"TaildropTarget\":1,\"TailscaleIPs\":[\"100.64.0.2\"]}}}";

static void missing_source_file(const char *dir)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "rq-file-missing");
    char file[128], out[256], expected[256];
    fmt(file, sizeof file, "%s/missing.txt", dir);
    char *argv[] = {"tailscale", api.flag, "file", "cp", file, "b:"};
    struct cli_child cli;
    cli_child_start(&cli, 6, argv, CLI_STDERR);
    CHECK(fake_localapi_answer(&api, STATUS_REQUEST, status));
    CHECK(fake_localapi_answer(&api, STATUS_REQUEST, status));
    CHECK(cli_child_finish(&cli, out, sizeof out) == 1);
    fmt(expected, sizeof expected, "open %s: no such file or directory\n", file);
    CHECK_STR(out, expected);
    fake_localapi_close(&api);
}

int main(void)
{
    cli_request_empty_stdin();
    char file[64], dir[64];
    scratch_dir(dir, sizeof dir, "rq-files");
    fmt(file, sizeof file, "%s/f.txt", dir);
    write_file(file, "abc");
    missing_source_file(dir);
    cli_request_run(
        "rq-file-targets", CLI_REQUEST_ARGS("file", "cp", "--targets"),
        CLI_REQUEST_SEQ(CLI_REQUEST_X(
            "GET /localapi/v0/file-targets HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                CLI_REQUEST_EMPTY,
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
            "[{\"Node\":{\"AllowedIPs\":[\"10.0.0.0/8\"],\"Addresses\":[\"100.64.0.2/32\","
            "\"fd00::2/128\"],\"ComputedName\":\"b\",\"Online\":true}}]")),
        0, "100.64.0.2\tb\n");
    cli_request_run(
        "rq-file-cp",
        CLI_REQUEST_ARGS("file", "cp", "--name=aZ09-_.~$&+:=@ ,;/?#%!é.txt", file, "b:"),
        CLI_REQUEST_SEQ(
            STATUS_EXCHANGE, STATUS_EXCHANGE, WATCH_EXCHANGE,
            CLI_REQUEST_X(
                "PUT /localapi/v0/file-put/s1/aZ09-_.~$&+:=@%20%2C%3B%2F%3F%23%25%21%C3%A9.txt "
                "HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                "Connection: close\r\nContent-Length: 3\r\n\r\n",
                CLI_REQUEST_REPLY("200 OK", 0))),
        0, "");
    cli_request_run(
        "rq-file-stdin", CLI_REQUEST_ARGS("file", "cp", "-", "b:"),
        CLI_REQUEST_SEQ(STATUS_EXCHANGE, STATUS_EXCHANGE, WATCH_EXCHANGE,
                        CLI_REQUEST_X("PUT /localapi/v0/file-put/s1/stdin.txt "
                                      "HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                                      "Connection: close\r\nTransfer-Encoding: chunked\r\n\r\n",
                                      CLI_REQUEST_REPLY("200 OK", 0))),
        0, "");
    cli_request_run(
        "rq-file-get", CLI_REQUEST_ARGS("file", "get", dir),
        CLI_REQUEST_SEQ(
            CLI_REQUEST_X(
                "GET /localapi/v0/files/?waitsec=0 HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                    CLI_REQUEST_EMPTY,
                "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n[{\"Name\":\"a+b.txt\",\"Size\":1}]"),
            CLI_REQUEST_X(
                "GET /localapi/v0/files/a+b.txt HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                "Connection: close\r\n" CLI_REQUEST_EMPTY,
                "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx"),
            CLI_REQUEST_X(
                "DELETE /localapi/v0/files/a+b.txt HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                "Connection: close\r\n" CLI_REQUEST_EMPTY,
                cli_request_no_content)),
        0, "");
    CHECK(!unlink(file));
    fmt(file, sizeof file, "%s/a+b.txt", dir);
    CHECK(!unlink(file));
    CHECK(!rmdir(dir));
    return 0;
}
