/* Poll the Linux kernel's transmit queue drop count for the active TUN device. */
#ifndef SUBSCALE_TUN_STATS_H
#define SUBSCALE_TUN_STATS_H

#ifndef UTS_OMIT_TUNDEVSTATS
void tun_stats_start(const char *name);
void tun_stats_stop(void);
#else
static inline void tun_stats_start(const char *name)
{
    (void)name;
}
static inline void tun_stats_stop(void)
{
}
#endif
#endif
