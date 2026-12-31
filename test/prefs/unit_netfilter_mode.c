/* NetfilterMode spellings both ways, with the reference's text for unknown values. */
#include "../support/check.h"
#include "prefs/netfilter_mode.h"

int main(void)
{
    static const char *const spelled[] = {"off", "nodivert", "on"};
    for (int m = NETFILTER_OFF; m <= NETFILTER_ON; m++) {
        enum netfilter_mode parsed = NETFILTER_OFF;
        CHECK_STR(netfilter_mode_name(m), spelled[m]);
        CHECK(netfilter_mode_parse(spelled[m], &parsed) == 0 && parsed == (enum netfilter_mode)m);
    }
    enum netfilter_mode parsed = NETFILTER_ON;
    CHECK(netfilter_mode_parse("On", &parsed) == -1 && parsed == NETFILTER_ON);
    CHECK(netfilter_mode_parse("", &parsed) == -1);
    CHECK_STR(netfilter_mode_name(3), "???");
    CHECK_STR(netfilter_mode_name(-1), "???");
    return 0;
}
