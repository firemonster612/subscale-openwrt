/* ipn.State: the backend's state, in the reference's numbering (it appears as a number
 * in Notify), and its names. */
#ifndef SUBSCALE_IPN_STATE_H
#define SUBSCALE_IPN_STATE_H

enum ipn_state {
    IPN_NO_STATE,
    IPN_IN_USE_OTHER_USER,
    IPN_NEEDS_LOGIN,
    IPN_NEEDS_MACHINE_AUTH,
    IPN_STOPPED,
    IPN_STARTING,
    IPN_RUNNING,
    IPN_UNKNOWN /* not the reference's: a state name this build does not know */
};
/* ipn.State.String, or "" for a value outside the enum. */
static inline const char *ipn_state_name(int state)
{
    static const char *const names[] = {"NoState",          "InUseOtherUser", "NeedsLogin",
                                        "NeedsMachineAuth", "Stopped",        "Starting",
                                        "Running"};
    return state >= 0 && state <= IPN_RUNNING ? names[state] : "";
}
#endif
