/* A bounded TCP listener for the CLI's HTTP commands. */
#ifndef SUBSCALE_CLI_HTTP_SERVER_H
#define SUBSCALE_CLI_HTTP_SERVER_H
int cli_http_listen(const char *address);
typedef void cli_http_handler(int fd, void *ctx);
/* Runs the initialized loop, forking one process per connection for handler.
 * Closes the listener and reaps remaining children. Returns errno or zero on shutdown. */
int cli_http_serve(int listener, cli_http_handler *serve, void *ctx);
#endif
