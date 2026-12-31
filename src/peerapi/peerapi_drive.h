/* Connect the drive proxy to PeerAPI's request parser and connection lifecycle. */
#ifndef SUBSCALE_PEERAPI_DRIVE_H
#define SUBSCALE_PEERAPI_DRIVE_H
#include <stddef.h>
#include <stdint.h>
struct peerapi_conn;
struct peerapi_drive;
struct netmap;
struct http1_header;

#ifndef UTS_OMIT_DRIVE
enum {
    DRIVE_PROXY_HEAD = 2304
};

size_t peerapi_drive_reply_headers(const struct peerapi_conn *c, struct http1_header *h);
int peerapi_drive_local(const struct peerapi_conn *c);
int peerapi_drive_access(const struct netmap *map);
void peerapi_drive_header(struct peerapi_conn *c, const char *name, const char *value);
int peerapi_drive_headers_done(struct peerapi_conn *c);
int peerapi_drive_body(struct peerapi_conn *c, const uint8_t *data, size_t len);
int peerapi_drive_feed(struct peerapi_conn *c, int result);
void peerapi_drive_close(struct peerapi_conn *c);
void peerapi_drive_cache_invalidate(void);
#else
static inline size_t peerapi_drive_reply_headers(const struct peerapi_conn *c,
                                                 struct http1_header *h)
{
    (void)c;
    (void)h;
    return 0;
}
static inline int peerapi_drive_access(const struct netmap *map)
{
    (void)map;
    return 0;
}
static inline int peerapi_drive_local(const struct peerapi_conn *c)
{
    (void)c;
    return 0;
}
static inline void peerapi_drive_header(struct peerapi_conn *c, const char *name, const char *value)
{
    (void)c;
    (void)name;
    (void)value;
}
static inline int peerapi_drive_headers_done(struct peerapi_conn *c)
{
    (void)c;
    return 0;
}
static inline int peerapi_drive_body(struct peerapi_conn *c, const uint8_t *data, size_t len)
{
    (void)c;
    (void)data;
    (void)len;
    return 0;
}
static inline int peerapi_drive_feed(struct peerapi_conn *c, int result)
{
    (void)c;
    (void)result;
    return 0;
}
static inline void peerapi_drive_close(struct peerapi_conn *c)
{
    (void)c;
}
static inline void peerapi_drive_cache_invalidate(void)
{
}
#endif
#endif
