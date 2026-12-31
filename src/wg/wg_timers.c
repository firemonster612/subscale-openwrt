/* WireGuard timers: retries, keepalives, rekeys and key erasure, found by a scan
 * of the sessions in use at most once per WG_MIN_TIMER_DELAY or when one is due.
 * Behavior follows wireguard-go/device/timers.go.
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: MIT */
#include "wg/wg.h"
#include "wg/wg_internal.h"
#include <stddef.h>
#include <stdint.h>

/* Every timer is armed at least this far ahead, so a timer armed since the
 * last scan is not due before this long after it. */
#define WG_MIN_TIMER_DELAY 1000
static uint64_t session_expires(const struct wg_session *s)
{
    if (s->state != WG_SESSION_ESTABLISHED)
        return 0;
    return s->erase - (WG_KEY_ERASE_AFTER - WG_REJECT_AFTER_TIME);
}
static uint64_t earliest_timer(const struct wg *w)
{
    uint64_t next = UINT64_MAX;
    for (unsigned i = 0; i < w->sessions_used; i++) {
        const struct wg_session *s = w->sessions + i;
        if (!s->peer)
            continue;
        const uint64_t timers[] = {s->retry, s->keepalive, s->new_handshake, s->erase,
                                   session_expires(s)};
        for (unsigned j = 0; j < sizeof timers / sizeof timers[0]; j++)
            if (timers[j] && timers[j] < next)
                next = timers[j];
    }
    return next;
}
static void session_timers(struct wg *w, struct wg_session *s, uint64_t now)
{
    if (s->erase && now >= s->erase) {
        /* wireguard-go removes an idle lazy peer here, its counters with it. */
        struct wg_peer *p = s->peer;
        wg_session_release(w, s);
        p->io = (struct wg_io_stats){0};
        return;
    }
    uint64_t expire = session_expires(s);
    if (expire && now >= expire)
        wg_note_session_state(w, s, WG_SESSION_EXPIRED);
    if (s->retry && now >= s->retry) {
        s->retry = 0;
        if (s->attempts > WG_MAX_TIMER_HANDSHAKES) {
            wg_drop_staged(w, s);
            wg_note_session_state(w, s, s->erase ? WG_SESSION_EXPIRED : WG_SESSION_NONE);
            s->keepalive = 0;
            if (!s->erase)
                s->erase = now + WG_KEY_ERASE_AFTER;
        } else {
            s->attempts++;
            wg_retry_handshake(w, s);
        }
    }
    if (s->keepalive && now >= s->keepalive) {
        s->keepalive = 0;
        wg_keepalive(w, s);
        if (s->another_keepalive) {
            s->another_keepalive = 0;
            s->keepalive = now + WG_KEEPALIVE_TIMEOUT;
        }
    }
    if (s->new_handshake && now >= s->new_handshake) {
        s->new_handshake = 0;
        wg_start_handshake(w, s);
    }
}
void wg_tick(struct wg *w, uint64_t now)
{
    if (now < w->now)
        return;
    w->now = now;
    if (now < w->scan_at)
        return;
    for (unsigned i = 0; i < w->sessions_used; i++)
        if (w->sessions[i].peer)
            session_timers(w, w->sessions + i, now);
    w->next_timer = earliest_timer(w);
    w->armed = 0;
    w->scan_at =
        w->next_timer < now + WG_MIN_TIMER_DELAY ? w->next_timer : now + WG_MIN_TIMER_DELAY;
}
uint64_t wg_next_deadline(const struct wg *w)
{
    /* Timers armed since the last scan are due after scan_at. */
    return w->armed ? w->scan_at : w->next_timer;
}
