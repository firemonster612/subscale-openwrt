/* Bounds shared by the bugreport CLI and LocalAPI handler. */
#ifndef SUBSCALE_LOCALAPI_BUGREPORT_H
#define SUBSCALE_LOCALAPI_BUGREPORT_H
enum {
    LOCALAPI_BUGREPORT_NOTE_MAX = 767 /* bytes in the escaped query value, excluding NUL */
};
#endif
