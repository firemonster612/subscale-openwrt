/* Private pieces of the sans-IO query path. */
#ifndef SUBSCALE_DNS_QUERY_INTERNAL_H
#define SUBSCALE_DNS_QUERY_INTERNAL_H
#include "base/netaddr.h"
#include "metrics/metrics.h"
#include <stddef.h>
#include <stdint.h>

/* A reply in the making: the answer steps fill it, dns_reply_write serializes it. */
struct dns_reply {
    unsigned id, flags, type, class, code, answers, max;
    unsigned local : 1;     /* answered by us rather than relayed for a forwarder */
    unsigned synthetic : 1; /* reused to synthesize a reply after upstream failure */
    const char *original, *soa, *target;
    struct netaddr ip;
};
#define dns_reply_count(r, id) ((r)->synthetic ? (void)0 : metric_inc(id))
struct dns_config;
int dns_name_reverse(const char *q, struct netaddr *out);
int dns_name_via(const char *q, unsigned type, struct netaddr *out);
int dns_name_bonjour(const char *q);
int dns_answer_ptr(const struct dns_config *c, const char *canon, struct dns_reply *r);
int dns_answer_name(const struct dns_config *c, const char *canon, struct dns_reply *r);
int dns_reply_write(uint32_t now, const struct dns_reply *r, uint8_t *out, size_t cap);
int dns_fallback_reply(const uint8_t *q, size_t n, uint8_t *out, size_t cap);
#endif
