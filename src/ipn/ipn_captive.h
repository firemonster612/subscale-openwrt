/* Linux daemon captive portal detection from IPN state and health changes. */
#ifndef SUBSCALE_IPN_CAPTIVE_H
#define SUBSCALE_IPN_CAPTIVE_H
#if !defined(UTS_OMIT_CAPTIVEPORTAL) && !defined(UTS_OMIT_HEALTH)
void ipn_captive_state_changed(void);
void ipn_captive_health(void);
#else
static inline void ipn_captive_state_changed(void)
{
}
static inline void ipn_captive_health(void)
{
}
#endif
#endif
