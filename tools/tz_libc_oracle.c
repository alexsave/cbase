// tz_libc_oracle.c - the libc differential of `make tz-update` (tools/tz_gen.py builds and runs it).
//
//   tz_libc_oracle <absolute zoneinfo dir>
//
// Linked against lib/tz/tz.c and a freshly written lib/tz/tzhist.c (every zone with its history), it
// reads each zone of that table twice: through lib/tz, and through the C library with
// TZ=":<dir>/<zone>", so libc reads the very bytes tz_gen.py compiled the history from. At every
// instant of the sample it compares the offset (tm_gmtoff against tz_offset_s), DST (tm_isdst against
// tz_isdst) and the abbreviation (tm_zone against tz_local's). The sample, per zone: each kept
// transition and a second either side; each transition of the zone's rule from the year of its last
// kept transition (1900 for a zone without a history) to 2100, and a second either side; and a fixed
// step of 169 hours from 1900-01-01 to 2101-01-01.
//
// Any disagreement outside EXCLUDED below is printed, naming the zone and the instant, and the exit
// status is 1: tz_gen.py then writes nothing. A zone file that cannot be opened is a disagreement too
// (glibc would quietly read a missing file as UTC).
//
// This is the one C source that calls localtime_r and tzset: core/test/unit_time_gate.c exempts it by
// name, because comparing lib/tz with libc is its whole job, and it runs only inside `make tz-update`.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../lib/tz/tz.h"

// Instants where libc and lib/tz are allowed to differ, each with its reason: [from, to) in UTC
// seconds, in one zone. Empty while every zone agrees; a line here is a decision, and a stale line
// (one that excuses nothing) is itself an error.
typedef struct {
    const char *zone;
    int64_t     from, to;
    const char *why;
} excluded;
static const excluded EXCLUDED[] = {
    { 0, 0, 0, 0 },
};
static int excused[sizeof EXCLUDED / sizeof EXCLUDED[0]];

static const int64_t FROM_1900 = -2208988800LL;   // 1900-01-01 00:00:00 UTC
static const int64_t TO_2101 = 4133980800LL;      // 2101-01-01 00:00:00 UTC
static const int64_t STEP = 169 * 3600;

static int  bad_zone;     // disagreements of the zone in hand
static long checked, disagreed;

static void utc_text(int64_t t, char *out, size_t n)
{
    int64_t days = t >= 0 ? t / 86400 : -((-t + 86399) / 86400), y;
    int64_t s = t - days * 86400;
    int m, d;
    tz_civil_from_days(days, &y, &m, &d);
    snprintf(out, n, "%04lld-%02d-%02dT%02d:%02d:%02dZ", (long long)y, m, d, (int)(s / 3600), (int)(s / 60 % 60), (int)(s % 60));
}

static int is_excluded(const char *zone, int64_t t)
{
    for (size_t i = 0; i < sizeof EXCLUDED / sizeof EXCLUDED[0]; i++) {
        if (!EXCLUDED[i].zone || strcmp(EXCLUDED[i].zone, zone) || t < EXCLUDED[i].from || t >= EXCLUDED[i].to) continue;
        excused[i] = 1;
        return 1;
    }
    return 0;
}

static void sample(int zone, const char *name, int64_t t)
{
    time_t tt = (time_t)t;
    struct tm tm;
    int off = 0, dst = tz_isdst(zone, t * 1000);
    char ab[TZ_ABBR_MAX] = "";
    tz_offset_s(zone, t * 1000, &off);
    tz_local(zone, t * 1000, NULL, NULL, ab, NULL);
    checked++;
    if (!localtime_r(&tt, &tm)) {
        fprintf(stderr, "tz_libc_oracle: %s at %lld: localtime_r failed\n", name, (long long)t);
        disagreed++;
        bad_zone++;
        return;
    }
    if (tm.tm_gmtoff == off && (tm.tm_isdst > 0) == dst && tm.tm_zone && !strcmp(tm.tm_zone, ab)) return;
    if (is_excluded(name, t)) return;
    disagreed++;
    if (bad_zone++ < 5) {
        char when[40];
        utc_text(t, when, sizeof when);
        printf("tz_libc_oracle: %s at %lld (%s): lib/tz %d %d %s, libc %ld %d %s\n", name, (long long)t, when, off, dst, ab,
               (long)tm.tm_gmtoff, tm.tm_isdst > 0, tm.tm_zone ? tm.tm_zone : "(null)");
    }
}

static void around(int zone, const char *name, int64_t t)
{
    sample(zone, name, t - 1);
    sample(zone, name, t);
    sample(zone, name, t + 1);
}

int main(int argc, char **argv)
{
    if (argc != 2 || argv[1][0] != '/') {
        fprintf(stderr, "usage: tz_libc_oracle <absolute zoneinfo dir>\n");
        return 2;
    }
    int zones_bad = 0;
    for (int z = 0; z < tz_zone_count; z++) {
        const char *name = tz_zones[z].name;
        const tz_hist *h = tz_zones[z].hist;
        char path[1024], env[1100];
        snprintf(path, sizeof path, "%s/%s", argv[1], name);
        FILE *f = fopen(path, "rb");
        if (!f) {
            printf("tz_libc_oracle: %s: cannot open %s\n", name, path);
            zones_bad++;
            disagreed++;
            continue;
        }
        fclose(f);
        snprintf(env, sizeof env, ":%s", path);
        setenv("TZ", env, 1);
        tzset();
        bad_zone = 0;
        int64_t y0 = 1900;
        if (h && h->n > 0) {
            for (int32_t j = 0; j < h->n; j++) around(z, name, h->at[j]);
            int64_t y;
            int m, d;
            int64_t last = h->at[h->n - 1];
            tz_civil_from_days(last >= 0 ? last / 86400 : -((-last + 86399) / 86400), &y, &m, &d);
            y0 = y;
        }
        tz_rule r;
        if (tz_rule_parse(tz_zones[z].rule, &r)) {
            printf("tz_libc_oracle: %s: the rule %s does not parse\n", name, tz_zones[z].rule);
            bad_zone++;
            disagreed++;
        } else {
            for (int64_t y = y0; y <= 2100; y++) {
                int64_t tr[2];
                if (tz_rule_transitions(&r, (int)y, tr) == 2) {
                    around(z, name, tr[0] / 1000);
                    around(z, name, tr[1] / 1000);
                }
            }
        }
        for (int64_t t = FROM_1900; t < TO_2101; t += STEP) sample(z, name, t);
        if (bad_zone) {
            zones_bad++;
            if (bad_zone > 5) printf("tz_libc_oracle: %s: %d disagreements in all\n", name, bad_zone);
        }
    }
    for (size_t i = 0; i < sizeof EXCLUDED / sizeof EXCLUDED[0]; i++) {
        if (EXCLUDED[i].zone && !excused[i]) {
            printf("tz_libc_oracle: the exclusion of %s excuses nothing: remove it\n", EXCLUDED[i].zone);
            disagreed++;
        }
    }
    printf("tz_libc_oracle: %d zones, %ld instants, %ld disagreements in %d zones\n", tz_zone_count, checked, disagreed, zones_bad);
    return disagreed ? 1 : 0;
}
