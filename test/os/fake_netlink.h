/* The descriptor that the fake kernels of router_fixture.h and netmon_fixture.h hand out for a
 * request socket. No file is open under it: their socket, sendto and recvfrom answer it. */
#ifndef SUBSCALE_TEST_FAKE_NETLINK_H
#define SUBSCALE_TEST_FAKE_NETLINK_H
enum {
    FAKE_NETLINK_FD = 900
};
#endif
