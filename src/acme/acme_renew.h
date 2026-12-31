/* When a valid cached certificate renews: the reference's ARI window or 2/3 of its lifetime. */
#ifndef SUBSCALE_ACME_RENEW_H
#define SUBSCALE_ACME_RENEW_H
#include "acme/acme_order.h"
#include "acme/acme_pair.h"
#include <stdint.h>
/* Fill the ARI CertID "base64url(AKI).base64url(serial)" of pair's leaf, and copy the
 * validity dates acme_pair_load_validity read into pair. */
int acme_previous(const struct acme_pair *pair, struct acme_previous *out);
/* Whether domain's renewal time, chosen by acme_renew_decide, has passed. */
enum acme_due {
    ACME_DUE_UNKNOWN, /* no check since start-up or the last issuance */
    ACME_DUE_NOT_YET,
    ACME_DUE_NOW
};
enum acme_due acme_renew_due(const char *domain, int64_t now);
/* Record and return a random time in the ARI window [window[0], window[1]], or with no
 * window (NULL) 2/3 through previous's lifetime. */
int64_t acme_renew_decide(const char *domain, const struct acme_previous *previous,
                          const int64_t *window);
void acme_renew_forget(const char *domain);
#endif
