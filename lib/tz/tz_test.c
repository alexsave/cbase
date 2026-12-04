/* tz_test.c - zones from POSIX rules (tz.h): every transition of the oracle (lib/tz/test/transitions.tsv, from
 * Python's zoneinfo, written by tools/tz_gen.py) reproduced by tz_rule_transitions, the local time one minute
 * either side of each, the gap and overlap of New York and Oslo, a weekly run across both changes, the fixed
 * zones at the year boundaries, the parser on every rule of lib/tz/tzdb.tsv, and its refusals.
 * The data files are read from $CBASE_ROOT (cbase.mk exports it) or the current directory.
 *
 * Exits 1 on any failure. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../test/check.h"
#include "tz.h"
#include "../num_parse.h"

/* Three made-up histories for the local-to-UTC cases of a zone with a history (hist_gaps below), each with a
 * fixed-offset footer equal to its last type. Times are UTC seconds; every one is a whole minute. */

/* Offsets 0, +1:00, +2:00: two gaps of 1 h, the second inside the +-2 h window of the first's offsets. */
static const int64_t at_up[] = { 1000020, 1001220 };
static const uint8_t ix_up[] = { 1, 2 };
static const tz_type ty_up[] = { { 0, 0, "AAA" }, { 3600, 0, "BBB" }, { 7200, 0, "CCC" } };
static const tz_hist h_up = { 2, 3, at_up, ix_up, ty_up };

/* Offsets 0, +0:30, +1:30: a gap of 30 min and, 10 minutes later, one of an hour. */
static const int64_t at_two[] = { 1000020, 1000620 };
static const uint8_t ix_two[] = { 1, 2 };
static const tz_type ty_two[] = { { 0, 0, "AAA" }, { 1800, 0, "BBB" }, { 5400, 0, "CCC" } };
static const tz_hist h_two = { 2, 3, at_two, ix_two, ty_two };

/* Offsets +1:00, 0, +2:00: an overlap of an hour (+1 to 0), then 30 minutes later a gap of two (0 to +2). */
static const int64_t at_od[] = { 1000020, 1001820 };
static const uint8_t ix_od[] = { 1, 2 };
static const tz_type ty_od[] = { { 3600, 0, "AAA" }, { 0, 0, "BBB" }, { 7200, 0, "CCC" } };
static const tz_hist h_od = { 2, 3, at_od, ix_od, ty_od };

/* A window (+-the largest offset) holding many distinct offsets: transitions a minute apart to offsets 1 minute,
 * 2, ... apart. 15 of them with type 0 is 16 offsets, the most a window holds (TZ_WINDOW_OFFS in tz.c); 17 is 18. */
static const int64_t at_sixteen[] = { 1000000, 1000060, 1000120, 1000180, 1000240, 1000300, 1000360, 1000420, 1000480, 1000540, 1000600, 1000660, 1000720, 1000780, 1000840 };
static const uint8_t ix_sixteen[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
static const tz_type ty_sixteen[] = { { 0, 0, "T0" }, { 60, 0, "T1" }, { 120, 0, "T2" }, { 180, 0, "T3" }, { 240, 0, "T4" }, { 300, 0, "T5" }, { 360, 0, "T6" }, { 420, 0, "T7" }, { 480, 0, "T8" }, { 540, 0, "T9" }, { 600, 0, "T10" }, { 660, 0, "T11" }, { 720, 0, "T12" }, { 780, 0, "T13" }, { 840, 0, "T14" }, { 900, 0, "T15" } };
static const tz_hist h_sixteen = { 15, 16, at_sixteen, ix_sixteen, ty_sixteen };
static const int64_t at_many[] = { 1000000, 1000060, 1000120, 1000180, 1000240, 1000300, 1000360, 1000420, 1000480, 1000540, 1000600, 1000660, 1000720, 1000780, 1000840, 1000900, 1000960 };
static const uint8_t ix_many[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17 };
static const tz_type ty_many[] = { { 0, 0, "T0" }, { 60, 0, "T1" }, { 120, 0, "T2" }, { 180, 0, "T3" }, { 240, 0, "T4" }, { 300, 0, "T5" }, { 360, 0, "T6" }, { 420, 0, "T7" }, { 480, 0, "T8" }, { 540, 0, "T9" }, { 600, 0, "T10" }, { 660, 0, "T11" }, { 720, 0, "T12" }, { 780, 0, "T13" }, { 840, 0, "T14" }, { 900, 0, "T15" }, { 960, 0, "T16" }, { 1020, 0, "T17" } };
static const tz_hist h_many = { 17, 18, at_many, ix_many, ty_many };

/* The zones this test links, as an app names its own (Makefile: APP_TZ_ZONES). */
const tz_zone tz_zones[] = {
    { "America/New_York", "EST5EDT,M3.2.0,M11.1.0", 0, 0 },
    { "America/Los_Angeles", "PST8PDT,M3.2.0,M11.1.0", 0, 0 },
    { "Europe/Oslo", "CET-1CEST,M3.5.0,M10.5.0/3", 0, 0 },
    { "Asia/Seoul", "KST-9", 0, 0 },
    { "Asia/Singapore", "<+08>-8", 0, 0 },
    { "Test/Up", "CCC-2", &h_up, 0 },
    { "Test/Two", "CCC-1:30", &h_two, 0 },
    { "Test/OverlapGap", "CCC-2", &h_od, 0 },
    { "Test/UpDst", "EST5EDT,M3.2.0,M11.1.0", &h_up, 0 },
    { "Test/Sixteen", "CCC-0:15", &h_sixteen, 0 },
    { "Test/Many", "CCC-0:17", &h_many, 0 },
};
const int tz_zone_count = 11;
/* tz_find's index (tz.h): the positions above in strcmp's order of the names, as the generators write it. */
const uint16_t tz_zone_order[] = { 1, 0, 3, 4, 2, 10, 7, 9, 6, 5, 8 };

static FILE *open_data(const char *rel)
{
    char path[512];
    const char *root = getenv("CBASE_ROOT");
    snprintf(path, sizeof path, "%s/%s", root && *root ? root : ".", rel);
    FILE *f = fopen(path, "r");
    if (!f) fprintf(stderr, "cannot open %s\n", path);
    return f;
}

static int64_t utc_ms(int y, int mo, int d, int h, int mi) { return ((int64_t)tz_days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60) * 1000; }

/* The next tab-separated field of *p (NUL-ended in place), or NULL at the end of the line. */
static char *next_field(char **p)
{
    if (!*p) return NULL;
    char *f = *p, *tab = strchr(f, '\t');
    *p = tab ? tab + 1 : NULL;
    if (tab) *tab = 0;
    return f;
}

static int num(char *f, int64_t lo, int64_t hi, int64_t *out) { return f && num_parse_i64(f, strlen(f), lo, hi, out); }

static void oracle(void)
{
    FILE *f = open_data("lib/tz/test/transitions.tsv");
    CHECK(f != NULL, "the oracle is there");
    if (!f) return;
    char line[512];
    tz_rule r = { 0 };
    char rule[256] = "", zone[64] = "";
    int rules = 0, from_year = 0, transitions = 0, expect = 0, seen_in_rule = 0;
    int64_t last_t = 0;
    int have = 0;
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = 0;
        if (line[0] == '#' || !line[0]) continue;
        char *cur = line;
        char *kind = next_field(&cur);
        if (kind[0] == 'H') break;   /* the history section, tz_hist_test's */
        if (kind[0] == 'Z') {
            if (have) CHECK(seen_in_rule == expect, "%s: the oracle holds %d transitions, the rule gives %d", zone, seen_in_rule, expect);
            char *z = next_field(&cur), *ru = next_field(&cur);
            int64_t y0 = 0;
            CHECK(z && ru && num(next_field(&cur), 2026, 2050, &y0), "a Z line: %s", line);
            if (!z || !ru) break;
            snprintf(zone, sizeof zone, "%s", z);
            snprintf(rule, sizeof rule, "%s", ru);
            from_year = (int)y0;
            TEST("oracle: every rule of the oracle parses");
            CHECK(tz_rule_parse(rule, &r) == 0, "%s: %s", zone, rule);
            rules++;
            have = 1;
            seen_in_rule = 0;
            /* two transitions a year from from_year to 2050 */
            expect = r.has_dst ? 2 * (2050 - from_year + 1) : 0;
            last_t = 0;
            continue;
        }
        int64_t t64, b64, a64;
        char *abbr;
        if (!(num(next_field(&cur), 0, INT64_MAX, &t64) && num(next_field(&cur), -1440, 1440, &b64) && num(next_field(&cur), -1440, 1440, &a64) &&
              (abbr = next_field(&cur)) != NULL)) {
            CHECK(0, "a T line: %s", line);
            continue;
        }
        long long t = (long long)t64;
        int before = (int)b64, after = (int)a64;
        seen_in_rule++;
        transitions++;
        int64_t ms = t * 1000, y;
        int mo, d;
        tz_civil_from_days(t / 86400, &y, &mo, &d);

        TEST("oracle: tz_rule_transitions gives each transition zoneinfo has");
        int64_t tr[2];
        CHECK(tz_rule_transitions(&r, (int)y, tr) == 2, "%s: %lld has a transition of year %d", zone, t, (int)y);
        CHECK(tr[0] == ms || tr[1] == ms, "%s %s: zoneinfo has %lld, rule gives %lld and %lld", zone, rule, (long long)ms, (long long)tr[0], (long long)tr[1]);
        CHECK(t > last_t, "%s: the oracle is in order", zone);
        last_t = t;

        TEST("oracle: one minute either side of a transition has the offset before and after");
        int off, off2;
        char ab[TZ_ABBR_MAX];
        CHECK(tz_rule_local(&r, ms - 60000, NULL, NULL, ab, &off) == 0 && off == before, "%s at %lld-1min: offset %d, zoneinfo %d", zone, t, off, before);
        CHECK(tz_rule_local(&r, ms + 60000, NULL, NULL, ab, &off2) == 0 && off2 == after, "%s at %lld+1min: offset %d, zoneinfo %d", zone, t, off2, after);
        CHECK(!strcmp(ab, abbr), "%s at %lld+1min: abbreviation %s, zoneinfo %s", zone, t, ab, abbr);
        CHECK(tz_rule_local(&r, ms - 1, NULL, NULL, NULL, &off) == 0 && off == before, "%s: a millisecond before is still before", zone);
        CHECK(tz_rule_local(&r, ms, NULL, NULL, NULL, &off) == 0 && off == after, "%s: the transition instant is after", zone);

        TEST("oracle: local times around a transition convert back");
        for (int m = -180; m <= 180; m += 15) {
            int32_t day;
            int minute, o;
            int64_t u = ms + m * 60000LL, back;
            tz_rule_local(&r, u, &day, &minute, NULL, &o);
            /* the local reading, put back through the rule: never later than the instant, and the same reading */
            int rc = tz_rule_utc_ms(&r, day, minute, &back);
            int32_t d2;
            int m2;
            tz_rule_local(&r, back, &d2, &m2, NULL, NULL);
            CHECK(rc >= 0 && d2 == day && m2 == minute, "%s: %+d min from %lld: %d/%d back as %d/%d", zone, m, t, day, minute, d2, m2);
            CHECK(back <= u, "%s: %+d min from %lld: the first reading of a time is not after the instant", zone, m, t);
        }
    }
    if (have) CHECK(seen_in_rule == expect, "%s: the oracle holds %d transitions, the rule gives %d", zone, seen_in_rule, expect);
    fclose(f);
    CHECK(rules >= 90 && transitions >= 1000, "the oracle was read: %d rules, %d transitions", rules, transitions);
}

static void gap_and_overlap(void)
{
    int ny = tz_find("America/New_York"), osl = tz_find("Europe/Oslo");
    int64_t u;
    TEST("gap: a time that never happens moves forward by the gap");
    CHECK(tz_utc_ms(ny, tz_days_from_civil(2027, 3, 14), 2 * 60 + 30, &u) == TZ_GAP && u == utc_ms(2027, 3, 14, 7, 30), "New York 02:30 on 2027-03-14 is %lld", (long long)u);
    char ab[TZ_ABBR_MAX];
    int32_t day;
    int minute, off;
    CHECK(tz_local(ny, u, &day, &minute, ab, &off) == 0 && minute == 3 * 60 + 30 && !strcmp(ab, "EDT") && off == -240, "that is 03:30 EDT");
    CHECK(tz_utc_ms(osl, tz_days_from_civil(2027, 3, 28), 2 * 60 + 30, &u) == TZ_GAP && u == utc_ms(2027, 3, 28, 1, 30), "Oslo 02:30 on 2027-03-28 is %lld", (long long)u);
    CHECK(tz_utc_ms(ny, tz_days_from_civil(2027, 3, 14), 2 * 60, &u) == TZ_GAP && u == utc_ms(2027, 3, 14, 7, 0), "the first minute of the gap");
    CHECK(tz_utc_ms(ny, tz_days_from_civil(2027, 3, 14), 3 * 60, &u) == TZ_OK && u == utc_ms(2027, 3, 14, 7, 0), "03:00 is the first minute after it");
    CHECK(tz_utc_ms(ny, tz_days_from_civil(2027, 3, 14), 1 * 60 + 59, &u) == TZ_OK && u == utc_ms(2027, 3, 14, 6, 59), "01:59 is before it");

    TEST("overlap: a time that happens twice takes the first");
    CHECK(tz_utc_ms(ny, tz_days_from_civil(2027, 11, 7), 1 * 60 + 30, &u) == TZ_OVERLAP && u == utc_ms(2027, 11, 7, 5, 30), "New York 01:30 on 2027-11-07 is %lld", (long long)u);
    CHECK(tz_local(ny, u, NULL, NULL, ab, NULL) == 0 && !strcmp(ab, "EDT"), "that is EDT");
    CHECK(tz_utc_ms(osl, tz_days_from_civil(2027, 10, 31), 2 * 60 + 30, &u) == TZ_OVERLAP && u == utc_ms(2027, 10, 31, 0, 30), "Oslo 02:30 on 2027-10-31 is %lld", (long long)u);
    CHECK(tz_local(osl, u, NULL, NULL, ab, NULL) == 0 && !strcmp(ab, "CEST"), "that is CEST");
    CHECK(tz_utc_ms(ny, tz_days_from_civil(2027, 11, 7), 2 * 60, &u) == TZ_OK && u == utc_ms(2027, 11, 7, 7, 0), "02:00 after the overlap is once");
    CHECK(tz_utc_ms(ny, tz_days_from_civil(2027, 11, 7), 0, &u) == TZ_OK && u == utc_ms(2027, 11, 7, 4, 0), "00:00 before it is once");

    TEST("gap: a southern zone's gap and overlap, and a zone whose DST is the lesser offset");
    tz_rule syd, dub;
    CHECK(tz_rule_parse("AEST-10AEDT,M10.1.0,M4.1.0/3", &syd) == 0 && tz_rule_parse("IST-1GMT0,M10.5.0,M3.5.0/1", &dub) == 0, "parse");
    CHECK(tz_rule_utc_ms(&syd, tz_days_from_civil(2026, 10, 4), 2 * 60 + 30, &u) == TZ_GAP && u == utc_ms(2026, 10, 3, 16, 30), "Sydney gap 02:30 2026-10-04 is %lld", (long long)u);
    CHECK(tz_rule_utc_ms(&syd, tz_days_from_civil(2027, 4, 4), 2 * 60 + 30, &u) == TZ_OVERLAP && u == utc_ms(2027, 4, 3, 15, 30), "Sydney overlap 02:30 2027-04-04 is %lld", (long long)u);
    CHECK(tz_rule_utc_ms(&dub, tz_days_from_civil(2027, 3, 28), 1 * 60 + 30, &u) == TZ_GAP && u == utc_ms(2027, 3, 28, 1, 30), "Dublin gap 01:30 2027-03-28 is %lld", (long long)u);
    CHECK(tz_rule_utc_ms(&dub, tz_days_from_civil(2027, 10, 31), 1 * 60 + 30, &u) == TZ_OVERLAP && u == utc_ms(2027, 10, 31, 0, 30), "Dublin overlap 01:30 2027-10-31 is %lld", (long long)u);

    TEST("gap: bad arguments write nothing");
    u = 7;
    CHECK(tz_utc_ms(ny, 0, 1440, &u) == TZ_ERR && tz_utc_ms(ny, 0, -1, &u) == TZ_ERR && tz_utc_ms(99, 0, 0, &u) == TZ_ERR && tz_utc_ms(-1, 0, 0, &u) == TZ_ERR && u == 7, "refused");
    CHECK(tz_local(99, 0, NULL, NULL, NULL, NULL) == -1 && tz_find("Mars/Olympus") == -1 && tz_find(NULL) == -1 && tz_find("America/New_Yorkx") == -1 && tz_find("America/New_Yor") == -1, "unknown zones");
    CHECK(tz_find("Asia/Singapore") == 4 && tz_find("America/New_York") == 0 && !strcmp(tz_zone_name(2), "Europe/Oslo") && tz_zone_name(11) == NULL, "the handles are positions");
}

static void weekly(void)
{
    int ny = tz_find("America/New_York"), osl = tz_find("Europe/Oslo");
    TEST("weekly: a 07:00 run stays at 07:00 local across both changes, and the cities' gap moves between 6 and 5 hours");
    int32_t d0 = tz_days_from_civil(2027, 1, 4);   /* a Monday */
    int five = 0, six = 0, ny_h[2] = { 0, 0 }, osl_h[2] = { 0, 0 };
    for (int w = 0; w < 52; w++) {
        int64_t un = 0, uo = 0;
        int32_t day, d2;
        int minute, m2;
        CHECK(tz_utc_ms(ny, d0 + 7 * w, 7 * 60, &un) == TZ_OK && tz_utc_ms(osl, d0 + 7 * w, 7 * 60, &uo) == TZ_OK, "week %d", w);
        CHECK(tz_local(ny, un, &day, &minute, NULL, NULL) == 0 && day == d0 + 7 * w && minute == 420, "New York week %d back at %d", w, minute);
        CHECK(tz_local(osl, uo, &d2, &m2, NULL, NULL) == 0 && d2 == d0 + 7 * w && m2 == 420, "Oslo week %d back at %d", w, m2);
        /* New York is later in the day UTC: 12:00 or 11:00 against Oslo's 06:00 or 05:00 */
        int hn = (int)((un / 3600000) % 24), ho = (int)((uo / 3600000) % 24);
        ny_h[hn == 11]++;
        osl_h[ho == 5]++;
        CHECK((hn == 12 || hn == 11) && (ho == 6 || ho == 5), "week %d: UTC hours %d and %d", w, hn, ho);
        int64_t g = ((int64_t)hn - ho);
        if (g == 6) six++;
        if (g == 5) five++;
    }
    CHECK(five == 3 && six == 49, "the gap is 5 hours in %d weeks and 6 in %d (2027-03-15..28 is two, 10-31..11-06 one)", five, six);
    CHECK(ny_h[1] == 34 && ny_h[0] == 18, "New York runs at 11:00 UTC for %d weeks, 12:00 for %d", ny_h[1], ny_h[0]);
    CHECK(osl_h[1] == 31 && osl_h[0] == 21, "Oslo runs at 05:00 UTC for %d weeks, 06:00 for %d", osl_h[1], osl_h[0]);
}

static void fixed(void)
{
    int seoul = tz_find("Asia/Seoul"), sg = tz_find("Asia/Singapore");
    char ab[TZ_ABBR_MAX];
    int32_t day;
    int minute, off;
    int64_t u;
    TEST("fixed: KST-9 and <+08>-8 at the year boundaries");
    CHECK(tz_local(seoul, utc_ms(2026, 12, 31, 14, 59) + 59999, &day, &minute, ab, &off) == 0 && day == tz_days_from_civil(2026, 12, 31) && minute == 1439 && !strcmp(ab, "KST") && off == 540, "Seoul one ms before the new year");
    CHECK(tz_local(seoul, utc_ms(2026, 12, 31, 15, 0), &day, &minute, ab, &off) == 0 && day == tz_days_from_civil(2027, 1, 1) && minute == 0 && off == 540, "Seoul at the new year");
    CHECK(tz_local(sg, utc_ms(2026, 12, 31, 15, 59), &day, &minute, ab, &off) == 0 && day == tz_days_from_civil(2026, 12, 31) && minute == 1439 && !strcmp(ab, "+08") && off == 480, "Singapore a minute before");
    CHECK(tz_local(sg, utc_ms(2026, 12, 31, 16, 0), &day, &minute, ab, &off) == 0 && day == tz_days_from_civil(2027, 1, 1) && minute == 0 && off == 480, "Singapore at the new year");
    CHECK(tz_utc_ms(seoul, tz_days_from_civil(2027, 1, 1), 0, &u) == TZ_OK && u == utc_ms(2026, 12, 31, 15, 0), "Seoul 00:00 is the evening before UTC");
    CHECK(tz_utc_ms(sg, tz_days_from_civil(2028, 2, 29), 23 * 60 + 59, &u) == TZ_OK && u == utc_ms(2028, 2, 29, 15, 59), "Singapore on a leap day");
    int64_t tr[2] = { 5, 5 };
    tz_rule r;
    CHECK(tz_rule_parse("KST-9", &r) == 0 && tz_rule_transitions(&r, 2027, tr) == 0 && tr[0] == 5, "a fixed rule has no transitions");
    CHECK(tz_local(sg, -1, &day, &minute, NULL, NULL) == 0 && day == 0 && minute == 8 * 60 - 1, "an instant before 1970 floors: 1969-12-31 23:59:59.999 UTC is 07:59 in Singapore");
}

static void parser(void)
{
    tz_rule r;
    TEST("parser: fields of a few rules");
    CHECK(tz_rule_parse("<+0330>-3:30", &r) == 0 && r.std_off == 12600 && !r.has_dst && !strcmp(r.std, "+0330"), "quoted name and offset with minutes");
    CHECK(tz_rule_parse("EST5", &r) == 0 && r.std_off == -18000 && !strcmp(r.std, "EST"), "POSIX sign is inverted");
    CHECK(tz_rule_parse("CET-1CEST,M3.5.0,M10.5.0/3", &r) == 0 && r.std_off == 3600 && r.dst_off == 7200 && r.has_dst && r.start.kind == 'M' && r.start.m == 3 && r.start.w == 5 &&
          r.start.d == 0 && r.start.time_s == 7200 && r.end.m == 10 && r.end.time_s == 3 * 3600, "CET's fields, /time default 02:00");
    CHECK(tz_rule_parse("<-02>2<-01>,M3.5.0/-1,M10.5.0/0", &r) == 0 && r.start.time_s == -3600 && r.end.time_s == 0 && r.dst_off == -3600, "a negative time");
    CHECK(tz_rule_parse("EET-2EEST,M3.4.4/50,M10.4.4/50", &r) == 0 && r.start.time_s == 50 * 3600, "an hour past a day (/50)");
    CHECK(tz_rule_parse("X<+01>-1", &r) == -1, "a name of fewer than three letters");
    CHECK(tz_rule_parse("<+0545>-5:45:30<+0645>-6:45:10,J1/167,300/-167:59:59", &r) == 0 && r.std_off == 20730 && r.dst_off == 24310 && r.start.kind == 'J' && r.end.kind == 'N' && r.start.time_s == 167 * 3600 && r.end.time_s == -(167 * 3600 + 59 * 60 + 59), "seconds, J and n dates, the extreme hours");
    CHECK(tz_rule_parse("EST5EDT", &r) == 0 && r.has_dst && r.start.m == 3 && r.start.w == 2 && r.end.m == 11 && r.end.w == 1 && r.dst_off == -14400, "no dates: the POSIX default dates and an hour of DST");
    CHECK(tz_rule_parse("EST5EDT4,M3.2.0,M11.1.0", &r) == 0 && r.dst_off == -14400, "an explicit DST offset");
    CHECK(tz_rule_parse("EST5EDT3,M3.2.0,M11.1.0", &r) == 0 && r.dst_off == -10800, "an explicit DST offset that is not an hour");

    TEST("parser: J and n dates, and the last week");
    int64_t tr[2];
    CHECK(tz_rule_parse("AAA0BBB,J60,J61", &r) == 0 && tz_rule_transitions(&r, 2028, tr) == 2 && tr[0] == utc_ms(2028, 3, 1, 2, 0) && tr[1] == utc_ms(2028, 3, 2, 1, 0), "J60 is March 1 even in a leap year");
    CHECK(tz_rule_parse("AAA0BBB,59,60", &r) == 0 && tz_rule_transitions(&r, 2028, tr) == 2 && tr[0] == utc_ms(2028, 2, 29, 2, 0) && tr[1] == utc_ms(2028, 3, 1, 1, 0), "n = 59 is February 29 in a leap year");
    CHECK(tz_rule_transitions(&r, 2027, tr) == 2 && tr[0] == utc_ms(2027, 3, 1, 2, 0), "and March 1 in another");
    CHECK(tz_rule_parse("AAA0BBB,J1,J365", &r) == 0 && tz_rule_transitions(&r, 2028, tr) == 2 && tr[1] == utc_ms(2028, 12, 31, 1, 0), "J365 is December 31");
    CHECK(tz_rule_parse("AAA0BBB,M10.5.0,M3.1.0", &r) == 0 && tz_rule_transitions(&r, 2027, tr) == 2 && tr[0] == utc_ms(2027, 10, 31, 2, 0), "the last Sunday of October 2027 is the 31st (the fifth)");
    CHECK(tz_rule_transitions(&r, 2026, tr) == 2 && tr[0] == utc_ms(2026, 10, 25, 2, 0), "and the 25th in 2026 (the fourth, since there is no fifth)");

    TEST("parser: every rule of lib/tz/tzdb.tsv parses, and the five of this test are the committed ones");
    FILE *f = open_data("lib/tz/tzdb.tsv");
    CHECK(f != NULL, "tzdb.tsv is there");
    if (f) {
        char line[512];
        int zones = 0, headed = 0, five = 0;
        while (fgets(line, sizeof line, f)) {
            line[strcspn(line, "\n")] = 0;
            if (!zones && !headed) {
                headed = 1;
                CHECK(!strncmp(line, "# tzdata ", 9), "the header line names the tzdata version: %s", line);
                continue;
            }
            if (line[0] == '#') continue;
            char *tab = strchr(line, '\t');
            CHECK(tab != NULL, "a zone line: %s", line);
            if (!tab) continue;
            *tab = 0;
            tz_rule pr;
            CHECK(tz_rule_parse(tab + 1, &pr) == 0, "%s: %s", line, tab + 1);
            CHECK(pr.std_off % 60 == 0 && pr.dst_off % 60 == 0, "%s: whole-minute offsets", line);
            zones++;
            int z = tz_find(line);
            if (z >= 0) {
                five++;
                CHECK(!strcmp(tz_zone_rule(z), tab + 1), "%s: the test's rule %s is committed as %s", line, tz_zone_rule(z), tab + 1);
            }
        }
        fclose(f);
        CHECK(zones >= 590 && five == 5, "%d zones, %d of the test's five", zones, five);
    }

    TEST("parser: refusals");
    const char *bad[] = {
        "", "EST", "EST5EDT,M3.2.0", "EST5EDT,M3.2.0,", "EST5EDT,,M11.1.0", "EST5EDT,M3.2.0,M11.1.0,M1.1.1",
        "EST5EDT,M3.2.0/168,M11.1.0", "EST5EDT,M3.2.0,M11.1.0/-168", "EST5EDT,M13.1.0,M11.1.0", "EST5EDT,M,M11.1.0",
        "EST5EDT,M3,M11.1.0", "EST5EDT,M0.1.0,M11.1.0", "EST5EDT,M3.6.0,M11.1.0", "EST5EDT,M3.0.0,M11.1.0", "EST5EDT,M3.2.7,M11.1.0",
        "EST5EDT,J0,J1", "EST5EDT,J366,J1", "EST5EDT,366,J1", "EST5EDT,M3.2.0,M11.1.0x", "EST5EDT,M3.2.0/1:60,M11.1.0",
        "EST5EDT,M3.2.0/1:5,M11.1.0", "EST25,M3.2.0,M11.1.0", "EST5:60", "EST5:00:60", "EST-", "<>5", "<+08", "<+0 8>-8",
        "ES5", "EST5EDT4:", "EST5 EDT", " EST5", "EST5EDT,M3.2.0,M11.1.0\n", "ABCDEFGH5", "<ABCDEFGH>5", "EST+-5", "EST5EDT,M-3.2.0,M11.1.0",
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        tz_rule pr;
        memset(&pr, 0x5a, sizeof pr);
        CHECK(tz_rule_parse(bad[i], &pr) == -1 && pr.std_off == 0x5a5a5a5a, "\"%s\" is refused and leaves the output alone", bad[i]);
    }
    CHECK(tz_rule_parse(NULL, &r) == -1, "NULL");
}

/* A local second L of a made-up zone to UTC. */
static void local_s(const char *zone, int64_t L, int rc, int64_t want_s, const char *what)
{
    int z = tz_find(zone);
    int64_t u = 0;
    int got = z < 0 ? -2 : tz_utc_ms(z, (int32_t)(L / 86400), (int)(L % 86400 / 60), &u);
    CHECK(got == rc && u == want_s * 1000, "%s: %s L=%lld: rc %d, %lld ms (want rc %d, %lld ms)", zone, what, (long long)L, got, (long long)u, rc, (long long)want_s * 1000);
}

static void hist_gaps(void)
{
    TEST("history gap: the gap is found from its own transition, not the smallest offset that would move forward");
    /* Up: the second gap is local 1004820..1008420 (+1:00 to +2:00 at 1001220). The offset 0 of the first
     * type is in the window and would answer L itself, a time an hour late. */
    local_s("Test/Up", 1001220 + 3600 + 1800, TZ_GAP, 1001220 + 1800, "the middle of the second gap moves forward by an hour");
    local_s("Test/Up", 1001220 + 3600, TZ_GAP, 1001220, "the start of the second gap");
    local_s("Test/Up", 1001220 + 7200 - 60, TZ_GAP, 1001220 + 3600 - 60, "the last minute of the second gap");
    local_s("Test/Up", 1001220 + 7200, TZ_OK, 1001220, "the first minute after it");
    local_s("Test/Up", 1000020 + 1800, TZ_GAP, 1000020 + 1800, "the middle of the first gap (moved forward by the hour read in +0)");
    local_s("Test/Up", 1000020 - 60, TZ_OK, 1000020 - 60, "a minute before the first");

    TEST("history gap: two gaps of different sizes close together");
    /* Two: gaps local 1000020..1001820 (30 min, in +0) and 1002420..1006020 (an hour, read in +0:30). */
    local_s("Test/Two", 1000920, TZ_GAP, 1000920, "the 30-minute gap is read in +0");
    local_s("Test/Two", 1004220, TZ_GAP, 1004220 - 1800, "the one-hour gap is read in +0:30");
    local_s("Test/Two", 1002420, TZ_GAP, 1002420 - 1800, "its first minute");
    local_s("Test/Two", 1006020, TZ_OK, 1006020 - 5400, "the first minute after it");
    local_s("Test/Two", 1001820, TZ_OK, 1000020, "between them, the last minute of the +0:30 stretch happens once");

    TEST("history gap: an overlap, then a gap, in one window");
    /* OverlapGap: 1000020..1003620 happens twice; the gap is local 1001820..1009020. */
    local_s("Test/OverlapGap", 1000920, TZ_OVERLAP, 1000920 - 3600, "the overlap takes the earliest instant (+1)");
    local_s("Test/OverlapGap", 1005000, TZ_GAP, 1005000, "the gap is read in +0");
    local_s("Test/OverlapGap", 1009020, TZ_OK, 1009020 - 7200, "the first minute after the gap");
}

/* Days and instants at and beyond the supported range (tz.h), in a zone of the rule alone, of a history
 * with a fixed footer and of a history with a DST footer. The sanitized build (asan_tz_test) turns an
 * overflow of any of them into a failure of its own. */
static void extremes(void)
{
    const char *names[] = { "America/New_York", "Test/Up", "Test/UpDst" };
    for (int i = 0; i < 3; i++) {
        int z = tz_find(names[i]);
        TEST("extremes: a day or an instant outside the supported range is an error, one inside it is answered");
        CHECK(z >= 0, "%s is in the table", names[i]);
        if (z < 0) continue;
        int64_t u = 7;
        const int32_t out_days[] = { TZ_DAY_LIMIT + 1, -TZ_DAY_LIMIT - 1, INT32_MAX, INT32_MIN };
        for (size_t k = 0; k < sizeof out_days / sizeof *out_days; k++)
            CHECK(tz_utc_ms(z, out_days[k], 1439, &u) == TZ_ERR && u == 7, "%s: tz_utc_ms day %d is refused", names[i], out_days[k]);
        const int64_t out_ms[] = { TZ_MS_LIMIT + 1, -TZ_MS_LIMIT - 1, INT64_MAX, INT64_MIN, INT64_MAX - 1, INT64_MIN + 1 };
        for (size_t k = 0; k < sizeof out_ms / sizeof *out_ms; k++) {
            int off = 7, day = 7, minute = 7;
            CHECK(tz_local(z, out_ms[k], &day, &minute, NULL, NULL) == -1 && day == 7 && minute == 7 && tz_offset_s(z, out_ms[k], &off) == -1 && off == 7 &&
                  tz_isdst(z, out_ms[k]) == -1, "%s: instant %lld is refused by tz_local, tz_offset_s and tz_isdst", names[i], (long long)out_ms[k]);
        }
        const int32_t in_days[] = { TZ_DAY_LIMIT, -TZ_DAY_LIMIT, TZ_DAY_LIMIT - 1, -TZ_DAY_LIMIT + 1, 0 };
        for (size_t k = 0; k < sizeof in_days / sizeof *in_days; k++) {
            int32_t day = 0;
            int minute = 0, rc = tz_utc_ms(z, in_days[k], 1439, &u);
            CHECK(rc >= 0 && tz_local(z, u, &day, &minute, NULL, NULL) == 0 && (rc != TZ_OK || (day == in_days[k] && minute == 1439)), "%s: day %d, minute 1439: rc %d, %lld ms, back to %d/%d", names[i], in_days[k], rc, (long long)u, day, minute);
        }
        const int64_t in_ms[] = { TZ_MS_LIMIT, -TZ_MS_LIMIT, TZ_MS_LIMIT - 1, -TZ_MS_LIMIT + 1 };
        for (size_t k = 0; k < sizeof in_ms / sizeof *in_ms; k++) {
            int off = 7, dst = tz_isdst(z, in_ms[k]);
            int32_t day = 0;
            CHECK(tz_local(z, in_ms[k], &day, NULL, NULL, NULL) == 0 && tz_offset_s(z, in_ms[k], &off) == 0 && off != 7 && dst >= 0 && (day > TZ_DAY_LIMIT - 2 || day < -TZ_DAY_LIMIT + 2),
                  "%s: instant %lld is answered (day %d, offset %d, dst %d)", names[i], (long long)in_ms[k], day, off, dst);
        }
    }
}

/* This file's table is hand written: no zone has a parsed rule, so every call parses the zone's text (tz.c's zone_rule).
 * The generated tables take the other path (tz_fast_test.c checks them). */
static void text_path(void)
{
    TEST("hand table: no zone has a parsed rule, and the text is parsed per call");
    int all_null = 1;
    for (int i = 0; i < tz_zone_count; i++) all_null &= tz_zones[i].parsed == NULL;
    CHECK(all_null, "every zone of this table has parsed == NULL");
    int ny = tz_find("America/New_York"), off = 0;
    int64_t summer = 1719835200000LL;   /* 2024-07-01T12:00:00Z */
    CHECK(ny >= 0 && tz_offset_s(ny, summer, &off) == 0 && off == -14400 && tz_isdst(ny, summer) == 1, "New York in July: offset %d", off);
}

/* A window that holds more distinct offsets than tz.c keeps is an error, not a silently wrong answer: the generator
 * proves no zone's does (tools/tz_gen.py), and a test build with one finds out here. */
static void many_offsets(void)
{
    int sixteen = tz_find("Test/Sixteen"), many = tz_find("Test/Many");
    int64_t u = 7;
    TEST("many offsets: a window of 16 distinct offsets is answered, one of 18 is an error");
    CHECK(sixteen >= 0 && many >= 0, "the zones are in the table");
    if (sixteen < 0 || many < 0) return;
    int64_t L = 1000440;   /* a whole minute inside the run of transitions */
    int rc = tz_utc_ms(sixteen, (int32_t)(L / 86400), (int)(L % 86400 / 60), &u);
    CHECK(rc >= 0 && rc <= TZ_OVERLAP, "16 offsets: rc %d", rc);
    u = 7;
    rc = tz_utc_ms(many, (int32_t)(L / 86400), (int)(L % 86400 / 60), &u);
    CHECK(rc == TZ_ERR && u == 7, "18 offsets: rc %d, %lld ms", rc, (long long)u);
}

int main(void)
{
    text_path();
    many_offsets();
    extremes();
    hist_gaps();
    oracle();
    gap_and_overlap();
    weekly();
    fixed();
    parser();
    return report("tz");
}
