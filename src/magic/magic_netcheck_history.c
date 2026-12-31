/* Keep bounded recent netcheck reports for the home choice, incremental probe plans and
 * exit-node suggestions between rounds. */
#include "base/loop.h"
#include "base/netaddr.h"
#include "magic/magic_net_internal.h"
#include "magic/magicsock.h"
#include "magic/netcheck.h"
#include "netmap/netmap.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Tailscale v1.104.7 retains 5 minutes plus ReportTimeout. Sixteen rounds cover
 * its 20-second minimum periodic interval; event-triggered rounds share this bound. */
enum {
    HISTORY_REPORTS = 16,
    HISTORY_AGE = 305000
};
/* A report's best latency per region (RegionLatency) and the families STUN measured. */
struct latency_report {
    uint64_t at;
    uint16_t region[NETCHECK_REGIONS];
    uint32_t latency[NETCHECK_REGIONS];
    uint8_t measured; /* enum magic_check_measured bits */
};
static struct {
    struct latency_report report[HISTORY_REPORTS];
    unsigned next;
} history;

static void add_latency(struct latency_report *report, const struct netcheck_probe *p)
{
    unsigned i = 0;
    while (i < NETCHECK_REGIONS && report->region[i] && report->region[i] != p->region)
        i++;
    if (i == NETCHECK_REGIONS)
        return;
    report->region[i] = p->region;
    if (!report->latency[i] || p->latency_us < report->latency[i])
        report->latency[i] = p->latency_us;
    report->measured |= MAGIC_MEASURED_ANY;
    if (p->mapped.family)
        report->measured |= (uint8_t)(1u << netaddr_slot(p->mapped.family));
}

void magic_netcheck_history(const struct netcheck_result *r)
{
    uint64_t now = loop_now();
    for (unsigned i = 0; i < HISTORY_REPORTS; i++)
        if (history.report[i].at && now - history.report[i].at > HISTORY_AGE)
            memset(&history.report[i], 0, sizeof history.report[i]);
    struct latency_report *report = &history.report[history.next++ % HISTORY_REPORTS];
    memset(report, 0, sizeof *report);
    report->at = now;
    for (size_t i = 0; i < r->nprobes; i++)
        if (r->probes[i].latency_us)
            add_latency(report, &r->probes[i]);
}

static uint32_t report_latency(const struct latency_report *report, uint16_t region)
{
    for (unsigned i = 0; i < NETCHECK_REGIONS && report->region[i]; i++)
        if (report->region[i] == region)
            return report->latency[i];
    return 0;
}

static const struct latency_report *last_report(void)
{
    return &history.report[(history.next - 1) % HISTORY_REPORTS];
}

uint32_t magic_region_latency(uint16_t region)
{
    uint32_t best = 0;
    for (unsigned i = 0; i < HISTORY_REPORTS; i++) {
        uint32_t latency = report_latency(&history.report[i], region);
        if (latency && (!best || latency < best))
            best = latency;
    }
    return best;
}

uint32_t magic_last_latency(uint16_t region)
{
    return report_latency(last_report(), region);
}

unsigned magic_last_measured(void)
{
    return last_report()->measured;
}

/* sortRegions and the incremental plan's region choice: the fastest regions of the last
 * report, unmeasured ones last, then the home region if they missed it. Regions marked
 * NoMeasureNoHome, and Avoid ones other than home, are left out. */
size_t magic_check_regions(const struct netmap *m, uint16_t home,
                           const struct nm_region *out[MAGIC_CHECK_INCREMENTAL_REGIONS + 1])
{
    const struct nm_region *preferred = NULL;
    uint32_t fastest[MAGIC_CHECK_INCREMENTAL_REGIONS];
    size_t count = 0;
    for (const struct nm_region *g = netmap_regions(m); g; g = netmap_next(m, g)) {
        if (g->no_measure || (g->avoid && g->region_id != home))
            continue;
        if (home && g->region_id == home)
            preferred = g;
        uint32_t latency = magic_last_latency(netmap_u16(g->region_id));
        latency = latency ? latency : UINT32_MAX;
        size_t i = 0;
        while (i < count && fastest[i] <= latency)
            i++;
        if (i == MAGIC_CHECK_INCREMENTAL_REGIONS)
            continue;
        count += count < MAGIC_CHECK_INCREMENTAL_REGIONS;
        for (size_t j = count - 1; j > i; j--) {
            fastest[j] = fastest[j - 1];
            out[j] = out[j - 1];
        }
        fastest[i] = latency;
        out[i] = g;
    }
    for (size_t i = 0; i < count; i++)
        if (out[i] == preferred)
            return count;
    if (preferred)
        out[count++] = preferred;
    return count;
}

void magic_netcheck_history_reset(void)
{
    memset(&history, 0, sizeof history);
}
