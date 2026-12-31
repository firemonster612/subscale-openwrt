/* Resolve OAuth client credentials into an auth key when OAuth support is built. */
#ifndef SUBSCALE_CLI_OAUTH_H
#define SUBSCALE_CLI_OAUTH_H
struct ipn_prefs;
#ifndef UTS_OMIT_OAUTHKEY
int cli_oauth_secret(const char *key);
int cli_oauth_key(const struct ipn_prefs *p, const char *auth_key, char *out);
#else
static inline int cli_oauth_secret(const char *key)
{
    (void)key;
    return 0;
}
static inline int cli_oauth_key(const struct ipn_prefs *p, const char *auth_key, char *out)
{
    (void)p;
    (void)auth_key;
    (void)out;
    return 0;
}
#endif
#endif
