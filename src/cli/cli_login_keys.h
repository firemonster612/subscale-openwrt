/* Shared OAuth token and auth-key API encoding for login. */
#ifndef SUBSCALE_CLI_LOGIN_KEYS_H
#define SUBSCALE_CLI_LOGIN_KEYS_H
#include <stddef.h>

#define CLI_LOGIN_KEYS_PATH "/api/v2/tailnet/-/keys"
enum {
    CLI_LOGIN_BASE_MAX = 768,
    CLI_LOGIN_URL_MAX = CLI_LOGIN_BASE_MAX + 48,
    CLI_LOGIN_TOKEN_MAX = 8192,
    CLI_LOGIN_AUTH_HEADER_MAX = 4096
};
enum cli_login_flow {
    CLI_LOGIN_OAUTH,
    CLI_LOGIN_WIF
};
struct cli_login_attributes {
    char base[CLI_LOGIN_BASE_MAX];
    int ephemeral, preauthorized;
};
struct cli_login_token {
    char access[CLI_LOGIN_AUTH_HEADER_MAX], type[40];
};
struct cli_remote_response;
struct ipn_prefs;

int cli_login_attributes(struct cli_login_attributes *attrs, const char *query,
                         enum cli_login_flow flow);
int cli_login_has_tags(const struct ipn_prefs *p);
int cli_login_form_escape(char *out, size_t cap, const char *raw);
int cli_login_basic(char *out, size_t cap, const char *user, const char *pass);
int cli_login_json_string(const char *data, size_t len, const char *name, char *out, size_t cap);
/* One token POST. The currently borrowed body can be used in a failing WIF HTTP response. */
int cli_login_token_post(enum cli_login_flow flow, const char *url, const char *form,
                         const char *auth, struct cli_login_token *token,
                         struct cli_remote_response *r);
int cli_login_create_key(const struct cli_login_attributes *attrs, const struct ipn_prefs *p,
                         const char *authorization, const char *agent, char *out);
#endif
