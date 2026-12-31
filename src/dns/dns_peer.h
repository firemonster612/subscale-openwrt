/* Resolve authenticated PeerAPI DNS requests using this node's resolver. */
#ifndef SUBSCALE_DNS_PEER_H
#define SUBSCALE_DNS_PEER_H
#include "dns/dns.h"
/* Query and config are consumed before return; completion borrows the reply.
 * Cancellation uses dns_fwd_cancel(ctx). Returns 0 or -1 on admission failure. */
int dns_peer_start(const struct dns_config *config, const uint8_t *query, size_t n,
                   dns_reply_cb done, void *ctx);
#endif
