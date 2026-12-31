/* preftype.NetfilterMode: the values of Prefs.NetfilterMode, which the CLI sets and the
 * router applies, and their --netfilter-mode spellings. */
#ifndef SUBSCALE_NETFILTER_MODE_H
#define SUBSCALE_NETFILTER_MODE_H
#include <stdint.h>

enum netfilter_mode {
    NETFILTER_OFF,
    NETFILTER_NODIVERT,
    NETFILTER_ON
};
/* NetfilterMode.String: "off", "nodivert" or "on", and "???" for any other value. */
const char *netfilter_mode_name(int64_t mode);
/* ParseNetfilterMode: the mode text spells into *mode; 0, or -1 for an unknown spelling. */
int netfilter_mode_parse(const char *text, enum netfilter_mode *mode);
#endif
