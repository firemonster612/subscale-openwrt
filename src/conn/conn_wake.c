/* Run conn_wake's deferred callbacks from the loop, oldest first. */
#include "base/loop.h"
#include "conn/conn.h"
#include "conn/conn_internal.h"
#include <stddef.h>
#include <stdint.h>

/* Streams waiting for conn_wake's callback, oldest first. */
static struct {
    struct conn *head, *tail;
    unsigned count;
    uint8_t running;
    struct loop_timer timer;
} conn_wakes;
void conn_unwake(struct conn *c)
{
    if (!c->waking)
        return;
    struct conn **p = &conn_wakes.head, *prev = NULL;
    while (*p != c) {
        prev = *p;
        p = &prev->wake_next;
    }
    *p = c->wake_next;
    if (conn_wakes.tail == c)
        conn_wakes.tail = prev;
    c->wake_next = NULL;
    c->waking = 0;
    conn_wakes.count--;
}
/* Serve only the streams queued before this pass, so one that keeps waking
 * itself cannot keep the loop from polling. */
static void wake_fire(struct loop_timer *t)
{
    conn_wakes.running = 1;
    for (unsigned n = conn_wakes.count; n && conn_wakes.head; n--) {
        struct conn *c = conn_wakes.head;
        conn_unwake(c);
        c->ready(c, CONN_WAKE);
    }
    conn_wakes.running = 0;
    if (conn_wakes.head)
        loop_timer_set(t, 1);
}
void conn_wake(struct conn *c)
{
    if (c->waking)
        return;
    c->waking = 1;
    if (conn_wakes.tail)
        conn_wakes.tail->wake_next = c;
    else
        conn_wakes.head = c;
    conn_wakes.tail = c;
    conn_wakes.count++;
    conn_wakes.timer.cb = wake_fire;
    if (!conn_wakes.running)
        loop_timer_set(&conn_wakes.timer, 0);
}
