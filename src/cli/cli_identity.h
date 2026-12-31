/* Resolve workload identity into an auth key. */
#ifndef SUBSCALE_CLI_IDENTITY_H
#define SUBSCALE_CLI_IDENTITY_H
struct ipn_prefs;
#ifndef UTS_OMIT_IDENTITYFEDERATION
int cli_identity_key(const struct ipn_prefs *p, char *out);
#else
static inline int cli_identity_key(const struct ipn_prefs *p, char *out)
{
    (void)p;
    (void)out;
    return 0;
}
#endif
#endif
