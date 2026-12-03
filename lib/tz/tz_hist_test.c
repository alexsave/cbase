/* tz_hist_test.c - every zone of the pinned tzdata with its history (lib/tz/tzhist.c, APP_TZ_HISTORY).
 *
 *   history oracle    every change Python's zoneinfo reports from 1800 to 2100 for each distinct zone
 *                     file (lib/tz/test/transitions.tsv, tools/tz_gen.py), each read a second before, at
 *                     and a second after, and a fixed 169-hour step from 1900 through 2100 against the
 *                     state the oracle carries forward: offset in seconds, DST and abbreviation. A zone
 *                     whose file is another's bytes (a link) shares that zone's history and rule.
 *   local oracle      local times at each transition of each distinct zone file and of its footer rule
 *                     (the start, middle and last second of a gap or overlap, and a second either side),
 *                     converted by tz_utc_ms and compared with zoneinfo's fold=0 answer: the code and UTC.
 *   rule vs history   for every zone, from the year after its last transition through 2100, the zone
 *                     (history path) answers as its rule alone (the zero-transition path): tz_local at
 *                     each rule transition and a second either side and on a 169-hour step, and
 *                     tz_utc_ms, codes included, every 10 minutes for three hours either side of each.
 *   fixed cases       New York in 2006 and 2007, an instant before 1970, New York's local mean time
 *                     (seconds in the offset), Moscow's 2011 and 2014 changes of standard offset as a
 *                     gap and an overlap, Lord Howe's 30-minute DST, and a gap and an overlap on both paths.
 *
 * The data file is read from $CBASE_ROOT (cbase.mk exports it) or the current directory. Exits 1 on any failure. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../test/check.h"
#include "tz.h"
#include "../num_parse.h"

static FILE *open_data(const char *rel)
{
    char path[512];
    const char *root = getenv("CBASE_ROOT");
    snprintf(path, sizeof path, "%s/%s", root && *root ? root : ".", rel);
    FILE *f = fopen(path, "r");
    if (!f) fprintf(stderr, "cannot open %s\n", path);
    return f;
}

static int64_t utc_s(int y, int mo, int d, int h, int mi, int s) { return (int64_t)tz_days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s; }

static char *next_field(char **p)
{
    if (!*p) return NULL;
    char *f = *p, *tab = strchr(f, '\t');
    *p = tab ? tab + 1 : NULL;
    if (tab) *tab = 0;
    return f;
}

static int num(char *f, int64_t lo, int64_t hi, int64_t *out) { return f && num_parse_i64(f, strlen(f), lo, hi, out); }

static int64_t year_start(int64_t y) { return (int64_t)tz_days_from_civil(y, 1, 1) * 86400; }

static int64_t year_of(int64_t t)
{
    int64_t y;
    int m, d;
    tz_civil_from_days(t >= 0 ? t / 86400 : -((-t + 86399) / 86400), &y, &m, &d);
    return y;
}

/* ---- the history oracle ------------------------------------------------------------------------ */

typedef struct {
    int32_t off;
    int     dst;
    char    abbr[TZ_ABBR_MAX];
} ostate;

#define MAX_STATES 64
#define MAX_CHANGES 4096

static ostate  g_states[MAX_STATES];
static int     g_nstates;
static int64_t g_at[MAX_CHANGES];
static int     g_to[MAX_CHANGES];
static int     g_nchanges, g_init;
static char    g_zone[64];
static long    g_samples;

static const int64_t FROM_1800 = -5364662400LL;

/* The oracle's state at t: the last change at or before it, or the initial one. */
static const ostate *oracle_at(int64_t t)
{
    int lo = 0, hi = g_nchanges;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (g_at[mid] <= t) lo = mid + 1;
        else hi = mid;
    }
    return &g_states[lo == 0 ? g_init : g_to[lo - 1]];
}

static void same(int z, int64_t t, const ostate *want, const char *what)
{
    int off = 0x7fffffff;
    char ab[TZ_ABBR_MAX] = "";
    int ok = tz_offset_s(z, t * 1000, &off) == 0 && tz_local(z, t * 1000, NULL, NULL, ab, NULL) == 0;
    int dst = tz_isdst(z, t * 1000);
    g_samples++;
    CHECK(ok && off == want->off && dst == want->dst && !strcmp(ab, want->abbr), "%s at %lld (%s): lib/tz %d %d %s, zoneinfo %d %d %s",
          g_zone, (long long)t, what, off, dst, ab, want->off, want->dst, want->abbr);
}

static void check_zone(void)
{
    int z = tz_find(g_zone);
    TEST("history oracle: every zone of the oracle is in the table");
    CHECK(z >= 0, "%s is not in tzhist.c", g_zone);
    if (z < 0) return;
    TEST("history oracle: a second before, at and after each change zoneinfo reports, 1800..2100");
    for (int i = 0; i < g_nchanges; i++) {
        int64_t t = g_at[i];
        same(z, t - 1, i ? &g_states[g_to[i - 1]] : &g_states[g_init], "a second before a change");
        same(z, t, &g_states[g_to[i]], "a change");
        if (i + 1 == g_nchanges || g_at[i + 1] > t + 1) same(z, t + 1, &g_states[g_to[i]], "a second after a change");
    }
    TEST("history oracle: a 169-hour step from 1900 through 2100");
    for (int64_t t = year_start(1900); t < year_start(2101); t += 169 * 3600) same(z, t, oracle_at(t), "a step");
}

static void history_oracle(void)
{
    FILE *f = open_data("lib/tz/test/transitions.tsv");
    CHECK(f != NULL, "the oracle is there");
    if (!f) return;
    static char seen[1024];
    char line[512];
    int zones = 0, aliases = 0, in_zone = 0;
    long changes = 0;
    int64_t prev = FROM_1800;
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = 0;
        char *cur = line, *kind = next_field(&cur);
        int64_t a, b, c;
        if (kind[0] == 'H' && !kind[1]) {
            if (in_zone) check_zone();
            char *n = next_field(&cur);
            CHECK(n != NULL, "an H line");
            snprintf(g_zone, sizeof g_zone, "%s", n ? n : "");
            g_nstates = g_nchanges = g_init = 0;
            prev = FROM_1800;
            in_zone = 1;
            zones++;
            int zi = tz_find(g_zone);
            if (zi >= 0 && zi < (int)sizeof seen) seen[zi] = 1;
        } else if (kind[0] == 'S' && !kind[1]) {
            char *ab = NULL;
            CHECK(num(next_field(&cur), -86400, 86400, &a) && num(next_field(&cur), 0, 1, &b) && (ab = next_field(&cur)) != NULL && strlen(ab) < TZ_ABBR_MAX &&
                  g_nstates < MAX_STATES, "an S line of %s", g_zone);
            if (g_nstates >= MAX_STATES || !ab) continue;
            g_states[g_nstates].off = (int32_t)a;
            g_states[g_nstates].dst = (int)b;
            snprintf(g_states[g_nstates].abbr, TZ_ABBR_MAX, "%s", ab);
            g_nstates++;
        } else if (kind[0] == 'I' && !kind[1]) {
            CHECK(num(next_field(&cur), 0, g_nstates - 1, &a), "an I line of %s", g_zone);
            g_init = (int)a;
        } else if (kind[0] == 'C' && !kind[1]) {
            CHECK(num(next_field(&cur), 1, INT64_MAX / 4, &a) && num(next_field(&cur), 0, g_nstates - 1, &c) && g_nchanges < MAX_CHANGES, "a C line of %s", g_zone);
            if (g_nchanges >= MAX_CHANGES) continue;
            prev += a;
            g_at[g_nchanges] = prev;
            g_to[g_nchanges++] = (int)c;
            changes++;
        } else if (kind[0] == 'A' && !kind[1]) {
            if (in_zone) check_zone();
            in_zone = 0;
            char *al = next_field(&cur), *to = next_field(&cur);
            int za = al ? tz_find(al) : -1, zt = to ? tz_find(to) : -1;
            TEST("history oracle: a zone whose file is another's bytes has that zone's history and rule");
            CHECK(za >= 0 && zt >= 0 && tz_zones[za].hist == tz_zones[zt].hist && !strcmp(tz_zones[za].rule, tz_zones[zt].rule), "%s is a link to %s",
                  al ? al : "?", to ? to : "?");
            if (za >= 0 && za < (int)sizeof seen) seen[za] = 1;
            aliases++;
        }
        (void)b;
    }
    if (in_zone) check_zone();
    fclose(f);
    TEST("history oracle: the oracle covers every zone of the table");
    int covered = 0;
    for (int i = 0; i < tz_zone_count && i < (int)sizeof seen; i++) {
        covered += seen[i];
        CHECK(seen[i], "%s is in the table, not in the oracle", tz_zones[i].name);
    }
    CHECK(zones >= 300 && aliases >= 200 && changes >= 30000 && covered == tz_zone_count && tz_zone_count >= 590,
          "the oracle was read: %d zones, %d links, %ld changes, %d of %d table zones, %ld samples", zones, aliases, changes, covered, tz_zone_count, g_samples);
}

/* ---- local time to UTC, from zoneinfo ---------------------------------------------------------- */

/* Every U zone / L local code offset case of the oracle: tz_utc_ms answers the code and UTC = local - offset
 * (zoneinfo's fold=0 answer, RFC 5545's rule: a gap moves forward, a time that happens twice is the first). */
static void local_oracle(void)
{
    FILE *f = open_data("lib/tz/test/transitions.tsv");
    CHECK(f != NULL, "the oracle is there");
    if (!f) return;
    char line[512];
    int z = -1;
    long cases = 0, gaps = 0, overlaps = 0, zones = 0;
    TEST("local oracle: each local time at a transition converts as zoneinfo's fold=0 says, code and UTC second");
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = 0;
        char *cur = line, *kind = next_field(&cur);
        if (kind[0] == 'U' && !kind[1]) {
            char *n = next_field(&cur);
            z = n ? tz_find(n) : -1;
            snprintf(g_zone, sizeof g_zone, "%s", n ? n : "");
            CHECK(z >= 0, "%s is in the table", g_zone);
            zones++;
        } else if (kind[0] == 'L' && !kind[1]) {
            int64_t L, code, off;
            int ok = num(next_field(&cur), -(1LL << 40), 1LL << 40, &L) && num(next_field(&cur), 0, 2, &code) && num(next_field(&cur), -86400, 86400, &off);
            CHECK(ok && z >= 0 && L % 60 == 0, "an L line of %s", g_zone);
            if (!ok || z < 0) continue;
            int64_t days = L >= 0 ? L / 86400 : -((-L + 86399) / 86400), u = 0;
            int got = tz_utc_ms(z, (int32_t)days, (int)((L - days * 86400) / 60), &u);
            cases++;
            gaps += code == TZ_GAP;
            overlaps += code == TZ_OVERLAP;
            CHECK(got == code && u == (L - off) * 1000, "%s: local %lld: rc %d, %lld s (zoneinfo: rc %d, %lld s)", g_zone, (long long)L, got, (long long)(u / 1000), (int)code, (long long)(L - off));
        }
    }
    fclose(f);
    CHECK(zones >= 300 && cases >= 40000 && gaps >= 10000 && overlaps >= 10000, "the local oracle was read: %ld zones, %ld cases (%ld gaps, %ld overlaps)", zones, cases, gaps, overlaps);
}

/* ---- the rule vs the history ------------------------------------------------------------------- */

static void rule_vs_history(void)
{
    int zones = 0;
    long locals = 0, utcs = 0, gaps = 0, overlaps = 0;
    for (int z = 0; z < tz_zone_count; z++) {
        const tz_hist *h = tz_zones[z].hist;
        tz_rule r;
        TEST("rule vs history: every zone's rule parses");
        CHECK(tz_rule_parse(tz_zones[z].rule, &r) == 0, "%s: %s", tz_zones[z].name, tz_zones[z].rule);
        if (!h) continue;
        TEST("rule vs history: a history is a type 0 and transitions in order");
        CHECK(h->n > 0 && h->ntypes > 0, "%s: %d transitions, %d types", tz_zones[z].name, h->n, h->ntypes);
        for (int32_t j = 0; j < h->n; j++)
            CHECK(h->idx[j] < h->ntypes && (j == 0 || h->at[j - 1] < h->at[j]), "%s: transition %d", tz_zones[z].name, j);
        zones++;
        int64_t y0 = year_of(h->at[h->n - 1]) + 1;
        const char *name = tz_zones[z].name;
        TEST("rule vs history: tz_local from the year after the last transition through 2100");
        for (int64_t y = y0; y <= 2100; y++) {
            int64_t tr[2];
            if (tz_rule_transitions(&r, (int)y, tr) != 2) continue;
            for (int k = 0; k < 2; k++) {
                for (int64_t d = -1000; d <= 1000; d += 1000) {
                    int32_t d1, d2;
                    int m1, m2, o1, o2;
                    char a1[TZ_ABBR_MAX], a2[TZ_ABBR_MAX];
                    tz_local(z, tr[k] + d, &d1, &m1, a1, &o1);
                    tz_rule_local(&r, tr[k] + d, &d2, &m2, a2, &o2);
                    locals++;
                    CHECK(d1 == d2 && m1 == m2 && o1 == o2 && !strcmp(a1, a2), "%s at %lld ms: history %d/%d %s %d, rule %d/%d %s %d", name, (long long)(tr[k] + d), d1, m1, a1, o1, d2, m2, a2, o2);
                }
            }
        }
        for (int64_t t = year_start(y0); t < year_start(2101); t += 169 * 3600) {
            int32_t d1, d2;
            int m1, m2, o1, o2;
            char a1[TZ_ABBR_MAX], a2[TZ_ABBR_MAX];
            tz_local(z, t * 1000, &d1, &m1, a1, &o1);
            tz_rule_local(&r, t * 1000, &d2, &m2, a2, &o2);
            locals++;
            CHECK(d1 == d2 && m1 == m2 && o1 == o2 && !strcmp(a1, a2), "%s at %lld: history %d/%d %s, rule %d/%d %s", name, (long long)t, d1, m1, a1, d2, m2, a2);
        }
        TEST("rule vs history: tz_utc_ms, codes included, around each rule transition through 2100");
        for (int64_t y = y0; y <= 2100; y++) {
            int64_t tr[2];
            int32_t jan = tz_days_from_civil(y, 1, 1);
            for (int k = 0; k < 2; k++) {
                int64_t u1 = 0, u2 = 0;
                int c1 = tz_utc_ms(z, jan + 180 * k, 12 * 60, &u1), c2 = tz_rule_utc_ms(&r, jan + 180 * k, 12 * 60, &u2);
                utcs++;
                CHECK(c1 == c2 && u1 == u2, "%s: noon of day %d: history %d %lld, rule %d %lld", name, jan + 180 * k, c1, (long long)u1, c2, (long long)u2);
            }
            if (tz_rule_transitions(&r, (int)y, tr) != 2) continue;
            for (int k = 0; k < 2; k++) {
                int64_t local0 = tr[k] / 1000 + r.std_off;
                for (int m = -180; m <= 180; m += 10) {
                    int64_t l = local0 + m * 60, days = l >= 0 ? l / 86400 : -((-l + 86399) / 86400);
                    int minute = (int)((l - days * 86400) / 60);
                    int64_t u1 = 0, u2 = 0;
                    int c1 = tz_utc_ms(z, (int32_t)days, minute, &u1), c2 = tz_rule_utc_ms(&r, (int32_t)days, minute, &u2);
                    utcs++;
                    gaps += c1 == TZ_GAP;
                    overlaps += c1 == TZ_OVERLAP;
                    CHECK(c1 == c2 && u1 == u2, "%s: day %lld minute %d: history %d %lld, rule %d %lld", name, (long long)days, minute, c1, (long long)u1, c2, (long long)u2);
                }
            }
        }
    }
    TEST("rule vs history: the comparison ran");
    CHECK(zones >= 250 && locals >= 1000000 && utcs >= 500000 && gaps >= 10000 && overlaps >= 10000, "%d zones with a history, %ld tz_local, %ld tz_utc_ms (%ld gaps, %ld overlaps)",
          zones, locals, utcs, gaps, overlaps);
}

/* ---- fixed cases ------------------------------------------------------------------------------- */

static void reads(int z, int64_t t, int32_t off_s, int dst, const char *abbr, const char *what)
{
    int off = 0;
    char ab[TZ_ABBR_MAX] = "";
    CHECK(tz_offset_s(z, t * 1000, &off) == 0 && off == off_s && tz_isdst(z, t * 1000) == dst && tz_local(z, t * 1000, NULL, NULL, ab, NULL) == 0 && !strcmp(ab, abbr),
          "%s: %d %d %s", what, off, tz_isdst(z, t * 1000), ab);
}

static void to_utc(int z, int y, int mo, int d, int h, int mi, int rc, int64_t want_s, const char *what)
{
    int64_t u = 0;
    int got = tz_utc_ms(z, tz_days_from_civil(y, mo, d), h * 60 + mi, &u);
    CHECK(got == rc && u == want_s * 1000, "%s: rc %d, %lld ms (want rc %d, %lld ms)", what, got, (long long)u, rc, (long long)want_s * 1000);
}

static void fixed_cases(void)
{
    int ny = tz_find("America/New_York"), msk = tz_find("Europe/Moscow"), lh = tz_find("Australia/Lord_Howe");
    CHECK(ny >= 0 && msk >= 0 && lh >= 0, "the zones are in the table");
    if (ny < 0 || msk < 0 || lh < 0) return;

    TEST("fixed: New York in 2006 (first Sunday of April) and 2007 (second Sunday of March)");
    reads(ny, utc_s(2006, 3, 20, 12, 0, 0), -18000, 0, "EST", "2006-03-20 is still EST");
    reads(ny, utc_s(2007, 3, 20, 12, 0, 0), -14400, 1, "EDT", "2007-03-20 is EDT");
    reads(ny, utc_s(2006, 4, 2, 7, 0, 0) - 1, -18000, 0, "EST", "a second before 2006's change");
    reads(ny, utc_s(2006, 4, 2, 7, 0, 0), -14400, 1, "EDT", "2006's change");
    reads(ny, utc_s(2006, 11, 2, 12, 0, 0), -18000, 0, "EST", "2006-11-02 is EST (the end was October 29)");
    reads(ny, utc_s(2007, 11, 2, 12, 0, 0), -14400, 1, "EDT", "2007-11-02 is EDT (the end is November 4)");
    to_utc(ny, 2006, 3, 12, 2, 30, TZ_OK, utc_s(2006, 3, 12, 7, 30, 0), "2006-03-12 02:30 happens once, in EST");
    to_utc(ny, 2007, 3, 11, 2, 30, TZ_GAP, utc_s(2007, 3, 11, 7, 30, 0), "2007-03-11 02:30 is a gap");

    TEST("fixed: an instant before 1970");
    reads(ny, utc_s(1960, 7, 1, 12, 0, 0), -14400, 1, "EDT", "New York 1960-07-01 is EDT");
    reads(ny, utc_s(1943, 1, 1, 12, 0, 0), -14400, 1, "EWT", "New York 1943 is war time");
    reads(msk, utc_s(1919, 6, 1, 12, 0, 0), 16279, 1, "MDST", "Moscow 1919-06-01 is MDST, +4:31:19 (DST with seconds)");
    reads(msk, utc_s(1919, 7, 1, 12, 0, 0), 14400, 1, "MSD", "Moscow 1919-07-01 is MSD, +4");

    TEST("fixed: a local mean time offset with seconds");
    reads(ny, utc_s(1880, 1, 1, 0, 0, 0), -17762, 0, "LMT", "New York before 1883-11-18 17:00 UTC is LMT -4:56:02");
    reads(ny, utc_s(1883, 11, 18, 17, 0, 0) - 1, -17762, 0, "LMT", "a second before the change");
    reads(ny, utc_s(1883, 11, 18, 17, 0, 0), -18000, 0, "EST", "the change");
    int32_t day;
    int minute, off_min;
    CHECK(tz_local(ny, utc_s(1880, 1, 1, 4, 56, 2) * 1000, &day, &minute, NULL, &off_min) == 0 && day == tz_days_from_civil(1880, 1, 1) && minute == 0 && off_min == -296,
          "1880-01-01 04:56:02 UTC is 00:00 local, offset -296 whole minutes (%d %d %d)", day, minute, off_min);
    to_utc(ny, 1880, 1, 1, 0, 0, TZ_OK, utc_s(1880, 1, 1, 4, 56, 2), "LMT midnight is 04:56:02 UTC");
    to_utc(ny, 1883, 11, 18, 12, 0, TZ_OVERLAP, utc_s(1883, 11, 18, 16, 56, 2), "12:00 on 1883-11-18 happens twice (LMT, then EST): the first");
    to_utc(ny, 1883, 11, 18, 12, 4, TZ_OK, utc_s(1883, 11, 18, 17, 4, 0), "12:04 is after the repeated 3:58");

    TEST("fixed: Moscow 2011 (+3 to +4) and 2014 (+4 to +3), standard both sides, a gap and an overlap at explicit transitions");
    reads(msk, utc_s(2011, 3, 26, 23, 0, 0) - 1, 10800, 0, "MSK", "Moscow a second before 2011's change");
    reads(msk, utc_s(2011, 3, 26, 23, 0, 0), 14400, 0, "MSK", "Moscow from 2011-03-27 02:00 local is +4, still standard");
    reads(msk, utc_s(2012, 1, 1, 0, 0, 0), 14400, 0, "MSK", "Moscow's winter of 2012 is +4");
    reads(msk, utc_s(2014, 10, 25, 22, 0, 0), 10800, 0, "MSK", "Moscow from 2014-10-26 02:00 local is +3");
    to_utc(msk, 2011, 3, 27, 2, 30, TZ_GAP, utc_s(2011, 3, 26, 23, 30, 0), "02:30 on 2011-03-27 is a gap, read in +3: 03:30 +4");
    CHECK(tz_local(msk, utc_s(2011, 3, 26, 23, 30, 0) * 1000, NULL, &minute, NULL, NULL) == 0 && minute == 3 * 60 + 30, "that is 03:30 local");
    to_utc(msk, 2011, 3, 27, 1, 59, TZ_OK, utc_s(2011, 3, 26, 22, 59, 0), "01:59 is before the gap");
    to_utc(msk, 2011, 3, 27, 3, 0, TZ_OK, utc_s(2011, 3, 26, 23, 0, 0), "03:00 is the first minute after it");
    to_utc(msk, 2014, 10, 26, 1, 30, TZ_OVERLAP, utc_s(2014, 10, 25, 21, 30, 0), "01:30 on 2014-10-26 happens twice: the first, in +4");
    to_utc(msk, 2014, 10, 26, 2, 0, TZ_OK, utc_s(2014, 10, 25, 23, 0, 0), "02:00 is after the overlap, in +3");
    to_utc(msk, 2014, 10, 26, 0, 59, TZ_OK, utc_s(2014, 10, 25, 20, 59, 0), "00:59 is before it");

    TEST("fixed: Lord Howe's 30-minute DST, in its history and under its rule");
    reads(lh, utc_s(1985, 1, 1, 0, 0, 0), 41400, 1, "+1130", "1985-01-01 is +1130 (an hour of DST then)");
    reads(lh, utc_s(1995, 12, 1, 0, 0, 0), 39600, 1, "+11", "1995-12-01 is +11 (half an hour)");
    reads(lh, utc_s(1995, 7, 1, 0, 0, 0), 37800, 0, "+1030", "1995-07-01 is +1030");
    to_utc(lh, 1995, 10, 29, 2, 15, TZ_GAP, utc_s(1995, 10, 28, 15, 45, 0), "02:15 on 1995-10-29 is in the 30-minute gap: 02:45 +11");
    to_utc(lh, 1996, 3, 31, 1, 45, TZ_OVERLAP, utc_s(1996, 3, 30, 14, 45, 0), "01:45 on 1996-03-31 happens twice: the first, in +11");
    reads(lh, utc_s(2030, 1, 1, 0, 0, 0), 39600, 1, "+11", "2030-01-01 is +11");
    to_utc(lh, 2030, 10, 6, 2, 15, TZ_GAP, utc_s(2030, 10, 5, 15, 45, 0), "02:15 on 2030-10-06 is in the gap: the rule's");
    to_utc(lh, 2031, 4, 6, 1, 45, TZ_OVERLAP, utc_s(2031, 4, 5, 14, 45, 0), "01:45 on 2031-04-06 happens twice: the first");

    TEST("fixed: a gap moves forward and an overlap takes the first instant, in the history and under the rule");
    to_utc(ny, 2006, 4, 2, 2, 30, TZ_GAP, utc_s(2006, 4, 2, 7, 30, 0), "history: 02:30 on 2006-04-02 is 03:30 EDT");
    CHECK(tz_local(ny, utc_s(2006, 4, 2, 7, 30, 0) * 1000, NULL, &minute, NULL, NULL) == 0 && minute == 3 * 60 + 30, "that is 03:30 local");
    to_utc(ny, 2006, 10, 29, 1, 30, TZ_OVERLAP, utc_s(2006, 10, 29, 5, 30, 0), "history: 01:30 on 2006-10-29 is the EDT one");
    to_utc(ny, 2030, 3, 10, 2, 30, TZ_GAP, utc_s(2030, 3, 10, 7, 30, 0), "rule: 02:30 on 2030-03-10 is 03:30 EDT");
    to_utc(ny, 2030, 11, 3, 1, 30, TZ_OVERLAP, utc_s(2030, 11, 3, 5, 30, 0), "rule: 01:30 on 2030-11-03 is the EDT one");

    TEST("fixed: the zones tz_skip.txt leaves out of tzdb.tsv are here with their explicit transitions");
    int gaza = tz_find("Asia/Gaza"), hav = tz_find("America/Havana");
    CHECK(gaza >= 0 && hav >= 0 && tz_find("Asia/Hebron") >= 0 && tz_find("Cuba") >= 0, "Gaza, Hebron, Havana and Cuba are in the table");
    if (hav >= 0) reads(hav, utc_s(2027, 1, 15, 12, 0, 0), -14400, 1, "CDT", "Havana stays on CDT through the winter of 2026-27");

    TEST("fixed: bad arguments");
    int o = 7;
    CHECK(tz_offset_s(-1, 0, &o) == -1 && tz_offset_s(tz_zone_count, 0, &o) == -1 && tz_offset_s(ny, 0, NULL) == -1 && o == 7, "tz_offset_s refuses");
    CHECK(tz_isdst(-1, 0) == -1 && tz_isdst(tz_zone_count, 0) == -1, "tz_isdst refuses");
    CHECK(tz_find("Mars/Olympus") == -1 && tz_find("America/New_Yor") == -1, "unknown zones");
}

int main(void)
{
    history_oracle();
    local_oracle();
    rule_vs_history();
    fixed_cases();
    return report("tz_hist");
}
