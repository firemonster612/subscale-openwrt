/* Bounded outbound SOCKS5 and HTTP proxies using the daemon's user dial path. */
#ifndef SUBSCALE_PROXY_H
#define SUBSCALE_PROXY_H
struct proxy_config {
    const char *socks_address, *http_address;
    const char *username, *password;
};
struct netmap;
struct ipn_prefs;
/* Update the selected exit node's DNS endpoint; returns 0, no Hostinfo change. */
int proxy_reconfig(const struct netmap *map, const struct ipn_prefs *prefs);
/* Borrow config strings until close. Listener names resolve asynchronously;
 * startup errors stop the event loop and are reported by proxy_failed(). */
#ifndef UTS_OMIT_OUTBOUNDPROXY
int proxy_start(const struct proxy_config *config);
int proxy_failed(void);
void proxy_close(void);
#else
static inline int proxy_start(const struct proxy_config *config)
{
    (void)config;
    return 0;
}
static inline int proxy_failed(void)
{
    return 0;
}
static inline void proxy_close(void)
{
}
#endif
#endif
