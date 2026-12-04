// tz_bench.c - the two hot calls of lib/tz, timed: tz_find over every zone name, and tz_local over a year
// of hourly instants (2026) in three zones, against the full table (lib/tz/tzhist.c, APP_TZ_HISTORY).
//
//   make bench-tz          (prints one line per measure: the median of RUNS runs, and the fastest and slowest)
//
// Each run does the whole pass REPS times; the time per call is the run's time over its calls. A checksum of
// every answer is printed so the calls cannot be optimised away and two builds can be seen to agree. Plain text,
// one "name median min max unit" line per measure.
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "../clock.h"
#include "tz.h"

#define RUNS 9

static int cmp_i64(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

static uint64_t g_sum;

// One tz_find pass: every name of the table, REPS times. ns per call.
static double find_run(int reps)
{
    int64_t t0 = host_mono_ns();
    for (int k = 0; k < reps; k++)
        for (int i = 0; i < tz_zone_count; i++) g_sum += (uint64_t)tz_find(tz_zones[i].name);
    return (double)(host_mono_ns() - t0) / ((double)reps * tz_zone_count);
}

// One tz_local pass: 8760 hourly instants of 2026 in each of three zones, the zone changing every call (as an
// expansion of many series in different zones does). ns per call.
static double local_run(const int *zones, int nz, int reps)
{
    int64_t start = (int64_t)tz_days_from_civil(2026, 1, 1) * 86400000;
    int64_t t0 = host_mono_ns();
    for (int k = 0; k < reps; k++)
        for (int h = 0; h < 8760; h++)
            for (int z = 0; z < nz; z++) {
                int32_t day;
                int minute, off;
                tz_local(zones[z], start + (int64_t)h * 3600000, &day, &minute, 0, &off);
                g_sum += (uint64_t)day * 1440 + (uint64_t)minute + (uint64_t)off;
            }
    return (double)(host_mono_ns() - t0) / ((double)reps * 8760 * nz);
}

static void report(const char *name, double *v)
{
    int64_t ps[RUNS];
    for (int i = 0; i < RUNS; i++) ps[i] = (int64_t)(v[i] * 1000);   // picoseconds, to sort as integers
    qsort(ps, RUNS, sizeof ps[0], cmp_i64);
    printf("%-28s %9.1f %9.1f %9.1f ns/call\n", name, ps[RUNS / 2] / 1000.0, ps[0] / 1000.0, ps[RUNS - 1] / 1000.0);
}

int main(void)
{
    const char *names[3] = { "America/New_York", "Europe/Oslo", "Australia/Sydney" };
    int zones[3];
    for (int i = 0; i < 3; i++)
        if ((zones[i] = tz_find(names[i])) < 0) {
            fprintf(stderr, "tz_bench: no zone %s\n", names[i]);
            return 1;
        }
    double f[RUNS], l[RUNS];
    find_run(20);   // warm
    local_run(zones, 3, 2);
    for (int r = 0; r < RUNS; r++) {
        f[r] = find_run(200);
        l[r] = local_run(zones, 3, 10);
    }
    printf("%-28s %9s %9s %9s\n", "measure (RUNS=9)", "median", "min", "max");
    report("tz_find, every name", f);
    report("tz_local, 3 zones hourly", l);
    printf("checksum %llu\n", (unsigned long long)g_sum);
    return 0;
}
