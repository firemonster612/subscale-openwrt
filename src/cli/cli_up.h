/* tailscale up's start request: the auth key it reads, the body it sends and the calls that
 * start the backend. */
#ifndef SUBSCALE_CLI_UP_H
#define SUBSCALE_CLI_UP_H
#include <stddef.h>
struct ipn_prefs;
struct json_w;

/* Read an auth-key file into TKA_AUTHKEY_MAX + 1 bytes and return the trimmed length. */
int cli_auth_key_read(const char *path, char *key, size_t *len);
int cli_login_file_read(const char *path, char *key, size_t cap, size_t *len);
/* Serialize up and login's start body in the JSON body buffer, which the caller gives
 * back with cli_json_body_give, even after a failure. */
int cli_up_request(struct json_w *w, const struct ipn_prefs *p, const char *key, size_t key_len);
/* Whether up starts an interactive login after /localapi/v0/start. */
enum cli_up_login {
    CLI_UP_NO_LOGIN,
    CLI_UP_LOGIN_INTERACTIVE
};
/* Check p with the daemon, send it with auth_key (a key, or file:path to read one) to
 * /localapi/v0/start, then start the login asked for. Returns 0 or cli_fail's 1. */
int cli_up_start(const struct ipn_prefs *p, const char *auth_key, enum cli_up_login login);
#endif
