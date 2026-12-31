/* Linux system information in tailcfg.Hostinfo JSON. */
#ifndef SUBSCALE_HOSTINFO_H
#define SUBSCALE_HOSTINFO_H
struct json_w;
void hostinfo_write(struct json_w *w);
int hostinfo_selinux_enforcing(void);
/* Coalesce probes while the child runs. NULL stops the probe and discards its result. */
void hostinfo_selinux_probe(void (*done)(int));
#endif
