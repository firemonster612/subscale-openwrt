/* Caller-owned, bounded WireGuard protocol state and sans-IO packet interface. */
#ifndef SUBSCALE_WG_H
#define SUBSCALE_WG_H
#include "base/key.h"
#include "netmap/netmap_peers.h"
#include "proto/noise.h"
#include "tailcfg/tailcfg.h"
enum wg_msg {
    WG_MSG_INITIATION = 1,
    WG_MSG_RESPONSE = 2,
    WG_MSG_COOKIE_REPLY = 3,
    WG_MSG_TRANSPORT = 4
};
/* Message layouts, from the WireGuard paper's section 5.4: each message starts with its
 * type, a little-endian 32-bit word; a sealed field is its plaintext and a tag. */
enum {
    WG_MESSAGE_TYPE_SIZE = 4,
    WG_KEY_SIZE = 32,       /* a Curve25519 key, a symmetric key or a hash */
    WG_TAG_SIZE = 16,       /* the ChaCha20-Poly1305 tag of every sealed field */
    WG_NONCE_SIZE = 12,     /* the AEAD nonce: four zero bytes, then the counter little-endian */
    WG_TIMESTAMP_SIZE = 12, /* TAI64N */
    WG_MAC_SIZE = 16,       /* mac1 and mac2, which end both handshake messages */
    WG_COOKIE_SIZE = 16,
    WG_COOKIE_NONCE_SIZE = 24,
    /* Initiation and response: the sender's index. Cookie reply and transport: the
     * receiver's. */
    WG_MSG_SENDER = WG_MESSAGE_TYPE_SIZE,
    WG_MSG_RECEIVER = WG_MESSAGE_TYPE_SIZE,
    WG_INIT_EPHEMERAL = WG_MSG_SENDER + 4,
    WG_INIT_STATIC = WG_INIT_EPHEMERAL + WG_KEY_SIZE,
    WG_INIT_TIMESTAMP = WG_INIT_STATIC + WG_KEY_SIZE + WG_TAG_SIZE,
    WG_INITIATION_SIZE = WG_INIT_TIMESTAMP + WG_TIMESTAMP_SIZE + WG_TAG_SIZE + 2 * WG_MAC_SIZE,
    WG_RESP_RECEIVER = WG_MSG_SENDER + 4,
    WG_RESP_EPHEMERAL = WG_RESP_RECEIVER + 4,
    WG_RESP_EMPTY = WG_RESP_EPHEMERAL + WG_KEY_SIZE,
    WG_RESPONSE_SIZE = WG_RESP_EMPTY + WG_TAG_SIZE + 2 * WG_MAC_SIZE,
    WG_COOKIE_NONCE = WG_MSG_RECEIVER + 4,
    WG_COOKIE_SEALED = WG_COOKIE_NONCE + WG_COOKIE_NONCE_SIZE,
    WG_COOKIE_REPLY_SIZE = WG_COOKIE_SEALED + WG_COOKIE_SIZE + WG_TAG_SIZE,
    WG_TRANSPORT_COUNTER = WG_MSG_RECEIVER + 4,
    WG_HEADER_SIZE = WG_TRANSPORT_COUNTER + 8 /* a transport message's, before its data */
};
_Static_assert(WG_INITIATION_SIZE == 148 && WG_RESPONSE_SIZE == 92 && WG_COOKIE_REPLY_SIZE == 64 &&
                   WG_HEADER_SIZE == 16,
               "WireGuard message sizes");
/* Whether the n bytes at p start a handshake message: an initiation, response or cookie
 * reply, its type a little-endian 32-bit word. */
static inline int wg_is_handshake(const uint8_t *p, size_t n)
{
    return n >= WG_MESSAGE_TYPE_SIZE && p[0] >= WG_MSG_INITIATION && p[0] <= WG_MSG_COOKIE_REPLY &&
        !p[1] && !p[2] && !p[3];
}
#define WG_MTU TAILCFG_MTU
#define WG_TRANSPORT_SIZE (WG_HEADER_SIZE + WG_TAG_SIZE)
/* Transport data is zero-padded to a multiple of 16 bytes before it is sealed. */
#define WG_PADDED(len) (((len) + 15) & ~(size_t)15)
#define WG_PACKET_SIZE (WG_MTU + WG_TRANSPORT_SIZE)
#define WG_REKEY_AFTER_MESSAGES (UINT64_C(1) << 60)
#define WG_REJECT_AFTER_MESSAGES (UINT64_MAX - 8192)
#define WG_REKEY_AFTER_TIME 120000
#define WG_REJECT_AFTER_TIME 180000
/* Every key of a session is erased this long after its last handshake. */
#define WG_KEY_ERASE_AFTER (UINT64_C(3) * WG_REJECT_AFTER_TIME)
#define WG_REKEY_TIMEOUT 5000
#define WG_KEEPALIVE_TIMEOUT 10000
#define WG_COOKIE_REFRESH_TIME 120000
/* wireguard-go's HandshakeInitationRate: a peer's initiations at most 50 a second. */
#define WG_INITIATION_INTERVAL 20
#define WG_MAX_TIMER_HANDSHAKES 18
#define WG_JITTER_MAX 334
/* Deliberate memory trade: 2,048 replay bits versus upstream's 8,192. */
#define WG_REPLAY_BITS 2048
#define WG_RATE_SOURCES 32
/* Handshake messages with a valid MAC1 within one second that put the device
 * under load: cookie replies and rate limits until WG_UNDER_LOAD_TIME after the
 * last message counted at or past it. wireguard-go counts 128 queued messages
 * (QueueHandshakeSize / 8); we have no queue and count arrivals. A replayed
 * initiation costs about 0.77 ms on a Cortex-A73 (2.67 X25519 of 290 us), so
 * 127 per second stay near a tenth of one core. */
#define WG_UNDER_LOAD_HANDSHAKES 128
#define WG_UNDER_LOAD_TIME 1000
#define WG_STAGED_PACKETS 16
#define WG_STAGED_PER_PEER 8
/* wg_lookup hashes public keys into one chain per peer slot, so a lookup costs
 * about one key comparison at any peer count. */
#define WG_PEER_CHAINS NETMAP_MAX_PEERS
/* Peers that hold a session at once, set by `make ACTIVE_PEERS=n`; magicsock's
 * path table has the same size. Each active peer costs about 2.7 KB (a 1,344-byte
 * session and a 1,304-byte path), paid only once used: pools are handed out in
 * slot order and loops stop at the highest slot used. Past the limit, a new peer
 * takes the session of the least recently active peer, unless that peer was
 * active within WG_SESSION_BUSY; then the new peer's packet or handshake is
 * dropped. Both are counted and logged (wg_pressure). An evicted peer keeps its
 * counters (wg_peer_io). */
#ifndef WG_MAX_SESSIONS
#define WG_MAX_SESSIONS (NETMAP_MAX_PEERS < 256 ? NETMAP_MAX_PEERS : 256)
#endif
/* How long a peer whose data went unanswered waits before it rekeys: within it,
 * the peer may still be mid-exchange, and evicting it would swallow its packets. */
#define WG_SESSION_BUSY (WG_KEEPALIVE_TIMEOUT + WG_REKEY_TIMEOUT)
_Static_assert(WG_MAX_SESSIONS >= 1 && WG_MAX_SESSIONS <= NETMAP_MAX_PEERS,
               "every session belongs to a peer slot");
struct wg_peer;
/* Where an authenticated packet came from, as the caller's transport names it. wg never reads
 * one: it hands back what wg_input was given, so the caller completes or casts the type. */
struct wg_endpoint;
enum wg_session_state {
    WG_SESSION_NONE,
    WG_SESSION_HANDSHAKING,
    WG_SESSION_ESTABLISHED,
    WG_SESSION_EXPIRED,
};
struct wg_session;
struct wg_cb {
    /* Callbacks consume buffers synchronously. Do not reenter wg from callbacks.
     * output must copy bytes if it needs to queue them. Transport loss is normal. */
    void (*output)(void *ctx, struct wg_peer *p, const uint8_t *buf, size_t n);
    void (*deliver)(void *ctx, struct wg_peer *p, uint8_t *ip, size_t n);
    /* Authenticated source, valid only for this callback; caller owns roaming. */
    void (*endpoint)(void *ctx, struct wg_peer *p, const struct wg_endpoint *src);
    /* Required: fresh TAI64N wall timestamp, big endian, including TAI base.
     * Clock must survive peer/device restarts; monotonic milliseconds won't do. */
    void (*timestamp)(void *ctx, uint8_t out[WG_TIMESTAMP_SIZE]);
    /* Required under load: canonical IP + port bytes, length 6 or 18.
     * IP comes first, followed by the two port bytes. */
    size_t (*endpoint_key)(void *ctx, const struct wg_endpoint *src, uint8_t out[18]);
    /* Cookie replies precede peer authentication and go to the source directly. */
    void (*reply)(void *ctx, const struct wg_endpoint *src, const uint8_t *buf, size_t n);
    /* Optional, wireguard-go's PeerPriorityMessageFunc: a new keypair has started to
     * send (the initiator took the response; the responder got its first packet on it),
     * rekeys included. Write an IP packet of at most cap bytes to ip to send on it ahead
     * of staged packets, or return 0 for none. */
    size_t (*priority)(void *ctx, struct wg_peer *p, uint8_t *ip, size_t cap);
    void (*session_state)(void *ctx, const struct wg_session *session, enum wg_session_state state);
};
/* The largest priority packet. wireguard-go allows 512 bytes; ours, a TSMP disco key
 * advertisement over IPv6, takes 73. */
#define WG_PRIORITY_SIZE 80
struct wg_replay {
    uint64_t highest, bits[WG_REPLAY_BITS / 64];
};
struct wg_keypair {
    uint8_t send[WG_KEY_SIZE], receive[WG_KEY_SIZE];
    uint64_t counter, created;
    struct wg_replay replay;
    uint32_t local, remote;
    uint8_t valid, initiator;
};
/* A pool entry named by its index plus one, so zero names none and ends a list: one of a
 * session's keypairs or a staged packet. Only wg_internal.h's accessors read it. */
struct wg_slot {
    uint8_t one_based;
};
/* A session's keypairs: current, previous and next, as wireguard-go keeps them. */
#define WG_KEYPAIRS 3
struct wg_io_stats {
    uint64_t rx, tx, handshake;
};
struct wg_session {
    struct wg_peer *peer;
    struct noise noise;
    uint8_t ephemeral[WG_KEY_SIZE], cookie[WG_COOKIE_SIZE], mac1[WG_MAC_SIZE];
    struct wg_keypair keys[WG_KEYPAIRS];
    uint64_t cookie_until, retry, keepalive, new_handshake, erase, last_sent, last_activity;
    uint32_t handshake_index, cookie_index;
    /* current, previous and next name keys; staged_head and staged_tail name wg.staged. */
    struct wg_slot current, previous, next;
    uint8_t attempts, another_keepalive, last_minute, sent_handshake, staged, state;
    struct wg_slot staged_head, staged_tail;
};
/* next and wg.staged_free are slots of wg.staged, none ending the peer and free lists. */
struct wg_staged {
    uint8_t packet[WG_PACKET_SIZE];
    uint16_t len;
    struct wg_slot next;
};
/* A peer slot named by its index in wg.peers plus one, so zero names none and ends a hash
 * chain or the free list. Only wg_internal.h's accessors read it. */
struct wg_peer_slot {
    uint16_t one_based;
};
struct wg_peer {
    uint64_t last_initiation;
    /* Ciphertext bytes and the last confirmed handshake (monotonic ms). They live on the
     * peer, as wireguard-go's do, so a session the pool evicts does not reset them. */
    struct wg_io_stats io;
    struct wg_session *session;
    struct wg_peer_slot next; /* the next peer in its hash chain or the free list */
    uint8_t used, received_initiation;
    struct node_public public_key;
    uint8_t last_timestamp[WG_TIMESTAMP_SIZE];
};
/* Source-IP token buckets: 20 handshakes/sec, burst 5, LRU replacement. */
struct wg_rate {
    uint64_t last;
    uint8_t ip[16], len;
    uint16_t credit;
};
/* Session pool pressure since wg_init, for diagnosis. */
struct wg_pressure {
    uint32_t evicted; /* sessions taken from a less recently active peer */
    uint32_t refused; /* sends and initiations dropped: every session was busy */
    uint32_t unknown; /* transport packets for a receiver index we do not hold */
    uint64_t logged;  /* when the last log line went out, ms; zero never */
};
struct wg {
    struct node_private private_key;
    struct node_public public_key;
    uint8_t mac1_key[WG_KEY_SIZE], cookie_key[WG_KEY_SIZE], secret[WG_KEY_SIZE];
    struct wg_peer *peers;
    size_t npeers;
    const struct wg_cb *cb;
    void *ctx;
    uint64_t now, secret_until;
    uint64_t under_load_until;     /* cookie replies and rate limits before this */
    uint64_t load_since;           /* start of the window load_count counts in */
    uint32_t load_count;           /* handshake messages with a valid MAC1 since then */
    uint64_t scan_at;              /* wg_tick looks for due timers no sooner than this */
    uint64_t next_timer;           /* the earliest timer at the last scan; UINT64_MAX none */
    uint8_t armed;                 /* a timer may have been armed since the last scan */
    struct wg_slot staged_free;    /* free list head */
    uint8_t staged_used;           /* staged packets ever handed out */
    uint16_t peers_used;           /* peer slots ever handed out */
    struct wg_peer_slot peer_free; /* free list head */
    uint16_t sessions_used;        /* session slots ever handed out */
    uint16_t live;                 /* sessions holding keys, for wg_live_peers */
    struct wg_pressure pressure;
    struct wg_rate rate[WG_RATE_SOURCES];
    struct wg_rate aggregate;
    struct wg_peer_slot peer_chains[WG_PEER_CHAINS]; /* each chain's first peer */
    /* Pools last: wg_close wipes everything before them, and their entries only when live. */
    struct wg_session sessions[WG_MAX_SESSIONS];
    struct wg_staged staged[WG_STAGED_PACKETS];
};
/* Call tick with monotonic milliseconds before processing packets. wg and peers
 * (at most 65535) must be zero: fresh .bss, or after wg_close. Only state in use gets touched,
 * so idle pool pages cost no RSS. */
void wg_init(struct wg *w, const struct node_private *priv, struct wg_peer *peers, size_t n,
             const struct wg_cb *cb, void *ctx);
/* Wipe every key, session, staged packet and peer, leaving wg and peers ready for wg_init. */
void wg_close(struct wg *w);
/* wireguard-go's ExpireCurrentKeypairs for every peer, as its SetPrivateKey runs it:
 * drop handshakes in flight and stop sending on current keys, but keep them for
 * receiving. A peer's next packet still decrypts, and our reply starts a handshake. */
void wg_expire_sending(struct wg *w);
struct wg_peer *wg_add(struct wg *w, const struct node_public *pub);
/* Does nothing to a peer slot not in use. */
void wg_remove(struct wg *w, struct wg_peer *p);
struct wg_peer *wg_lookup(struct wg *w, const struct node_public *pub);
/* Receiver indexes name their session slot (index % WG_MAX_SESSIONS), so this
 * looks at one session whatever the number of peers. */
struct wg_peer *wg_lookup_index(struct wg *w, uint32_t receiver);
/* buf points to 16 reserved header bytes; IP starts at buf+16. len is IP length,
 * cap is the entire buffer capacity, including header, padding and AEAD tag.
 * Returns 0 for sent/staged, -1 for invalid input or a pool of busy sessions.
 * Staging preserves FIFO order, with at most eight packets per peer. A full
 * shared pool drops the oldest packet of the peer with the largest queue. */
int wg_send(struct wg *w, struct wg_peer *p, uint8_t *buf, size_t len, size_t cap);
/* The newest packet staged for p, waiting for its handshake, or NULL; *count gets how many
 * wait. p may be NULL, for none. */
const struct wg_staged *wg_staged_newest(const struct wg *w, const struct wg_peer *p,
                                         unsigned *count);
/* Returns 0 for authenticated/accepted, -1 for dropped; buf may be overwritten.
 * deliver receives only valid IPv4/IPv6 packets with padding removed. IP source
 * authorization and routing belong to the caller, not this crypto module. */
int wg_input(struct wg *w, uint8_t *buf, size_t n, const struct wg_endpoint *src);
void wg_tick(struct wg *w, uint64_t now_ms);
/* UINT64_MAX means no timer. Use one loop_timer for the returned deadline, which
 * may be early: wg_tick then finds nothing due and the next call is exact. */
uint64_t wg_next_deadline(const struct wg *w);
/* Peers whose session completed a handshake and still holds keys, the peers
 * wgengine.Status reports with a LastHandshake. */
unsigned wg_live_peers(const struct wg *w);
/* Whether wireguard-go would still hold peer at now (Device.LookupActivePeer): while it has a
 * session, and after the pool evicts that session until its keys would have been erased.
 * *io gets its counters then, zeros otherwise. peer may be NULL, for none. */
int wg_peer_io(const struct wg_peer *peer, uint64_t now, struct wg_io_stats *io);
/* n bytes of peer's WireGuard messages went out, as SendBuffers counts them: only once the
 * transport took them, so the caller reports each send's result, not its attempt. */
void wg_peer_sent(struct wg_peer *peer, size_t n);
#endif
