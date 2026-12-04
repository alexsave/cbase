/* tz_fast_test.c - lib/tz's two fast paths against the code they replaced, over every zone of the pinned tzdata
 * (lib/tz/tzhist.c, APP_TZ_HISTORY):
 *
 *   tz_find     the binary search over tz_zone_order against the linear scan it replaced (old_find below), for
 *               every zone name and for NEAR_MISSES names one edit from a zone name (a byte changed, the name
 *               cut short or extended), drawn from lib/rng.h under the seed TZ_FAST_SEED; and the index itself:
 *               a permutation of the positions, the names strictly ascending in byte order.
 *   in_dst      the memoised in_dst against the old one (old_in_dst below, the code as it was, verbatim but for
 *               the names), for every zone whose rule has DST. in_dst reads nothing of a zone but its parsed
 *               rule, so the zones are checked through their distinct rules (190 zones, 29 rules on tzdata
 *               2026f: every zone that shares a rule makes exactly the calls its rule makes): every hour from 1900-01-01 to 2100-12-31 and
 *               the minute before, the second before, the instant, the second after and the minute after
 *               every transition of 1899..2101, the zones interleaved (each instant in every zone in turn), as
 *               an expansion of many series reads them; then each zone alone across every year boundary; then
 *               with an entry planted in the memo slot looked up (another year's, a rule one field away), which
 *               must never be taken; and a thread of its own, whose memo starts empty, against the main
 *               thread's answers.
 *
 * It includes tz.c itself (in_dst is static there) and links lib/tz/tzhist.c. Exits 1 on any failure. */
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
#include "tz.c"
#include "../rng.h"
#include "../test/check.h"

#define TZ_FAST_SEED UINT64_C(0x747a5f66696e6431)   /* "tz_find1" */
#define NEAR_MISSES  1000

/* ---- the code replaced, kept as the oracle ------------------------------------------------------------------ */

static int old_find(const char *name)
{
    if (!name) return -1;
    for (int i = 0; i < tz_zone_count; i++) {
        const char *a = tz_zones[i].name, *b = name;
        while (*a && *a == *b) a++, b++;
        if (*a == *b) return i;
    }
    return -1;
}

static int32_t old_date_day(const tz_date *t, int64_t year)
{
    if (t->kind == 'M') {
        int32_t first = tz_days_from_civil(year, t->m, 1);
        int32_t day = first + (t->d - tz_weekday(first) + 7) % 7 + (t->w - 1) * 7;
        if (day >= first + month_days(year, t->m)) day -= 7;   // week 5 is the last, not the fifth
        return day;
    }
    int32_t jan1 = tz_days_from_civil(year, 1, 1);
    if (t->kind == 'J') return jan1 + t->n - 1 + (leap(year) && t->n >= 60);
    return jan1 + t->n;
}

static void old_year_trans(const tz_rule *r, int64_t year, int64_t s[2])
{
    s[0] = (int64_t)old_date_day(&r->start, year) * 86400 + r->start.time_s - r->std_off;
    s[1] = (int64_t)old_date_day(&r->end, year) * 86400 + r->end.time_s - r->dst_off;
}

static int old_in_dst(const tz_rule *r, int64_t t)
{
    if (!r->has_dst) return 0;
    int64_t y;
    int m, d;
    tz_civil_from_days(fdiv(t + r->std_off, 86400), &y, &m, &d);
    int64_t best = INT64_MIN;
    int dst = 0;
    for (int k = -1; k <= 1; k++) {
        int64_t s[2];
        old_year_trans(r, y + k, s);
        if (s[0] <= t && s[0] > best) { best = s[0]; dst = 1; }
        if (s[1] <= t && s[1] > best) { best = s[1]; dst = 0; }
    }
    return dst;
}

/* ---- tz_find --------------------------------------------------------------------------------------------- */

/* A search that does not narrow (lo = mid) never returns: the watchdog turns that into a failure. */
static void find_hung(int sig)
{
    (void)sig;
    static const char msg[] = "tz_fast: FAIL tz_find: no answer within 20 s (a search that does not narrow)\n";
    ssize_t w = write(2, msg, sizeof msg - 1);
    (void)w;
    _exit(1);
}

static void find_index(void)
{
    TEST("tz_find index");
    static unsigned char seen[65536];
    int perm = 1, asc = 1;
    for (int i = 0; i < tz_zone_count; i++) {
        if (tz_zone_order[i] >= tz_zone_count || seen[tz_zone_order[i]]++) perm = 0;
        if (i > 0 && name_cmp(tz_zones[tz_zone_order[i - 1]].name, tz_zones[tz_zone_order[i]].name) >= 0) asc = 0;
    }
    CHECK(perm, "tz_zone_order is a permutation of the positions");
    CHECK(asc, "tz_zone_order's names ascend strictly in byte order (strcmp, case-sensitive)");
}

static void find_every_name(void)
{
    TEST("tz_find every name");
    int bad = 0;
    for (int i = 0; i < tz_zone_count; i++) {
        int got = tz_find(tz_zones[i].name);
        if (got != i || got != old_find(tz_zones[i].name)) {
            if (bad++ < 5) fprintf(stderr, "  tz_find(\"%s\") = %d, old scan %d, position %d\n", tz_zones[i].name, got, old_find(tz_zones[i].name), i);
        }
    }
    CHECK(bad == 0, "every name finds its own position, as the old scan did");
    CHECK(tz_find(NULL) == -1, "NULL is -1");
    CHECK(tz_find("") == -1, "the empty name is -1");
    CHECK(tz_find("America/New_Yor") == -1 && tz_find("America/New_Yorkx") == -1, "a prefix and an extension are -1");
    CHECK(tz_find("america/new_york") == -1 && tz_find("AMERICA/NEW_YORK") == -1, "names compare case-sensitively");
    CHECK(tz_find("Etc/GMT") >= 0 && tz_find("Etc/GMT+1") >= 0 && tz_find("Etc/GMT") != tz_find("Etc/GMT+1"), "a name that is a prefix of another is its own");
    CHECK(tz_find("\x01") == -1 && tz_find("\xff") == -1 && tz_find("Zulu~") == -1, "below the first and above the last");
}

/* One edit of a zone name: a byte changed (to another printable byte, or to one past 0x7f), the name cut to a
 * shorter length, or one to three bytes added. */
static void near_miss(uint64_t *rng, char *out, size_t cap)
{
    const char *n = tz_zones[rng_u32(rng) % (uint32_t)tz_zone_count].name;
    size_t len = strlen(n);
    memcpy(out, n, len + 1);
    switch (rng_u32(rng) % 3) {
    case 0: {
        size_t at = rng_u32(rng) % len;
        unsigned char c;
        do c = (unsigned char)(rng_u32(rng) % 8 == 0 ? 0x80 + rng_u32(rng) % 0x80 : 0x20 + rng_u32(rng) % 0x5f);
        while (c == (unsigned char)out[at]);
        out[at] = (char)c;
        break;
    }
    case 1:
        out[rng_u32(rng) % len] = 0;
        break;
    default: {
        size_t add = 1 + rng_u32(rng) % 3;
        for (size_t k = 0; k < add && len + 1 < cap; k++) out[len++] = (char)(0x20 + rng_u32(rng) % 0x5f);
        out[len] = 0;
    }
    }
}

static void find_near_misses(void)
{
    TEST("tz_find near misses");
    uint64_t rng = TZ_FAST_SEED;
    int bad = 0, found = 0;
    for (int i = 0; i < NEAR_MISSES; i++) {
        char s[96];
        near_miss(&rng, s, sizeof s);
        int got = tz_find(s), want = old_find(s);
        if (got != want && bad++ < 5) fprintf(stderr, "  tz_find(\"%s\") = %d, old scan %d\n", s, got, want);
        found += want >= 0;
    }
    CHECK(bad == 0, "every near miss answers as the old scan did");
    CHECK(found < NEAR_MISSES / 10, "the near misses are mostly misses");
}

/* ---- in_dst ---------------------------------------------------------------------------------------------- */

#define MAX_DST 640

static tz_rule g_rules[MAX_DST];
static int     g_nrules, g_nzones;
static long    g_instants;

static int same_rule(const tz_rule *a, const tz_rule *b)
{
    return a->std_off == b->std_off && a->dst_off == b->dst_off && same_date(&a->start, &b->start) && same_date(&a->end, &b->end);
}

/* The distinct parsed rules of the zones with DST (what year_trans reads: the offsets and the two dates), and two
 * made-up rules with the dates tzdata 2026f never writes, Jn and n, a southern one among them. */
static void load_dst_rules(void)
{
    static const char *const madeup[] = { "AAA3BBB,J60/1,J300/25", "<-05>5<-04>,250/0,40/-1" };
    for (int z = 0; z < tz_zone_count; z++) {
        tz_rule r;
        if (tz_rule_parse(tz_zones[z].rule, &r) || !r.has_dst) continue;
        g_nzones++;
        int i = 0;
        while (i < g_nrules && !same_rule(&g_rules[i], &r)) i++;
        if (i == g_nrules && g_nrules < MAX_DST) g_rules[g_nrules++] = r;
    }
    for (int k = 0; k < 2; k++)
        if (tz_rule_parse(madeup[k], &g_rules[g_nrules]) == 0) g_rules[g_nrules++].has_dst = 1;
}

/* One instant in every zone, in turn: 1 when each answers as the old in_dst. */
static int all_zones_at(int64_t t, int *bad)
{
    int ok = 1;
    for (int i = 0; i < g_nrules; i++) {
        if (in_dst(&g_rules[i], t) != old_in_dst(&g_rules[i], t)) {
            if ((*bad)++ < 5) fprintf(stderr, "  zone rule %d at %lld: in_dst %d, old %d\n", i, (long long)t, in_dst(&g_rules[i], t), old_in_dst(&g_rules[i], t));
            ok = 0;
        }
        g_instants++;
    }
    return ok;
}

static const int64_t T1900 = -2208988800LL, T2101 = 4133980800LL;   /* 1900-01-01 and 2101-01-01, UTC */

static void dst_hourly(void)
{
    TEST("in_dst hourly 1900-2100");
    int bad = 0;
    for (int64_t t = T1900; t < T2101; t += 3600) all_zones_at(t, &bad);
    CHECK(bad == 0, "every zone with DST, every hour of 1900..2100, answers as the old in_dst");
}

static void dst_transitions(void)
{
    TEST("in_dst at transitions");
    static const int64_t around[] = { -60, -1, 0, 1, 60 };
    int bad = 0;
    for (int64_t y = 1899; y <= 2101; y++)
        for (int i = 0; i < g_nrules; i++) {
            int64_t s[2];
            old_year_trans(&g_rules[i], y, s);
            for (int k = 0; k < 2; k++)
                for (int a = 0; a < 5; a++) {
                    int64_t t = s[k] + around[a];
                    if (in_dst(&g_rules[i], t) != old_in_dst(&g_rules[i], t) && bad++ < 5)
                        fprintf(stderr, "  zone rule %d, %lld transition %d %+lld s: in_dst %d, old %d\n", i, (long long)y, k, (long long)around[a], in_dst(&g_rules[i], t), old_in_dst(&g_rules[i], t));
                    g_instants++;
                }
        }
    CHECK(bad == 0, "the minute and the second either side of every transition of 1899..2101 answer as the old in_dst");
}

/* Each zone alone, walking each New Year of 1900..2101 in its standard local time from 36 hours before to 36 after,
 * an hour at a time, then the same years backwards: the memo holds the year just left when the next begins. */
static void dst_year_boundaries(void)
{
    TEST("in_dst at year boundaries");
    int bad = 0;
    for (int i = 0; i < g_nrules; i++) {
        const tz_rule *r = &g_rules[i];
        for (int pass = 0; pass < 2; pass++)
            for (int64_t k = 0; k <= 201; k++) {
                int64_t y = pass ? 2101 - k : 1900 + k;
                int64_t ny = (int64_t)tz_days_from_civil(y, 1, 1) * 86400 - r->std_off;
                for (int64_t t = ny - 36 * 3600; t <= ny + 36 * 3600; t += 3600) {
                    if (in_dst(r, t) != old_in_dst(r, t) && bad++ < 5)
                        fprintf(stderr, "  zone rule %d, New Year %lld %+lld h: in_dst %d, old %d\n", i, (long long)y, (long long)((t - ny) / 3600), in_dst(r, t), old_in_dst(r, t));
                    g_instants++;
                }
            }
    }
    CHECK(bad == 0, "each zone alone across every New Year, forwards and backwards, answers as the old in_dst");
}

/* A planted entry: the memo slot (rule, year) is looked up in holds, as a collision can leave there, the entry of
 * the year before, the year after, or a rule one field away (each date's kind, month, week, weekday, day number
 * and time, each offset), with that entry's own right transitions. in_dst must not take it: it is planted again before each
 * probe of every hour of the year, and each probe must answer as the old in_dst. */
static int g_planted_bad;

static void plant_and_probe(const tz_rule *r, int64_t year, const tz_rule *key, int64_t key_year)
{
    for (int64_t h = 0; h < 8760; h++) {
        int64_t t = (int64_t)tz_days_from_civil(year, 1, 1) * 86400 - r->std_off + h * 3600;
        trans_memo *e = &memo[memo_slot(r, year)];
        e->start = key->start;
        e->end = key->end;
        e->std_off = key->std_off;
        e->dst_off = key->dst_off;
        e->year = key_year;
        e->used = 1;
        old_year_trans(key, key_year, e->s);
        if (in_dst(r, t) != old_in_dst(r, t) && g_planted_bad++ < 5)
            fprintf(stderr, "  rule %s%d, year %lld, hour %lld: a planted entry (year %lld) was taken\n", r->std, r->std_off, (long long)year, (long long)h, (long long)key_year);
        g_instants++;
    }
}

static void dst_planted(void)
{
    TEST("in_dst planted entries");
    static const int64_t years[] = { 1970, 2026, 2100 };
    for (int i = 0; i < g_nrules; i++)
        for (int yi = 0; yi < 3; yi++) {
            const tz_rule *r = &g_rules[i];
            int64_t y = years[yi];
            plant_and_probe(r, y, r, y - 1);
            plant_and_probe(r, y, r, y + 1);
            for (int f = 0; f < 14; f++) {
                tz_rule k = *r;
                tz_date *dt = f < 7 ? &k.start : &k.end;
                switch (f % 7) {
                case 0: dt->time_s += 3600; break;
                case 1: dt->w = dt->w % 5 + 1; break;
                case 2: dt->d = (dt->d + 1) % 7; break;
                case 3: dt->m = dt->m % 12 + 1; break;
                case 4: dt->kind = dt->kind == 'N' ? 'J' : 'N'; break;   /* the kind alone */
                case 5: dt->n = dt->n % 300 + 1; break;
                default: if (f < 7) k.std_off += 5400; else k.dst_off += 5400; break;   /* off the hourly grid by half an hour */
                }
                plant_and_probe(r, y, &k, y);
            }
        }
    CHECK(g_planted_bad == 0, "an entry of another year or of a rule one field away, left in the slot, is never taken");

    /* An empty memo (a new thread's) is all zeros: year 0 and a rule of zeros, which a caller's own tz_rule can
     * be (tz_rule_local takes any). Its empty entries must not be taken for that rule's years around 0. */
    memset(memo, 0, sizeof memo);
    tz_rule z;
    memset(&z, 0, sizeof z);
    z.has_dst = 1;
    int bad = 0;
    for (int64_t t = -2 * 366 * 86400LL - 62167219200LL; t < 2 * 366 * 86400LL - 62167219200LL; t += 3600) {   /* around 0000-01-01 */
        bad += in_dst(&z, t) != old_in_dst(&z, t);
        g_instants++;
    }
    CHECK(bad == 0, "an empty memo entry is never taken, even for a rule of zeros in year 0");
}

/* A second thread, its memo its own and empty, reads every zone at each hour of 2026 against the main thread's
 * answers, written first; the main thread meanwhile reads the same instants in reverse order. */
static unsigned char g_want[MAX_DST][8760];

static void *other_thread(void *arg)
{
    int64_t t0 = (int64_t)tz_days_from_civil(2026, 1, 1) * 86400;
    long *bad = arg;
    for (int h = 0; h < 8760; h++)
        for (int i = 0; i < g_nrules; i++)
            if (in_dst(&g_rules[i], t0 + h * 3600) != g_want[i][h]) ++*bad;
    return NULL;
}

static void dst_threads(void)
{
    TEST("in_dst two threads");
    int64_t t0 = (int64_t)tz_days_from_civil(2026, 1, 1) * 86400;
    for (int h = 0; h < 8760; h++)
        for (int i = 0; i < g_nrules; i++) g_want[i][h] = (unsigned char)old_in_dst(&g_rules[i], t0 + h * 3600);
    long bad_other = 0, bad_main = 0;
    pthread_t th;
    CHECK(pthread_create(&th, NULL, other_thread, &bad_other) == 0, "the second thread starts");
    for (int h = 8759; h >= 0; h--)
        for (int i = 0; i < g_nrules; i++)
            if (in_dst(&g_rules[i], t0 + h * 3600) != g_want[i][h]) bad_main++;
    pthread_join(th, NULL);
    CHECK(bad_other == 0 && bad_main == 0, "two threads at once each answer as the old in_dst");
}

int main(void)
{
    signal(SIGALRM, find_hung);
    alarm(20);
    find_index();
    find_every_name();
    find_near_misses();
    alarm(0);

    load_dst_rules();
    TEST("in_dst zones");
    CHECK(g_nzones > 150 && g_nrules > 20, "the table holds the zones with DST and their rules, and the two made-up ones");
    dst_hourly();
    dst_transitions();
    dst_year_boundaries();
    dst_planted();
    dst_threads();
    printf("tz_fast: %d zones with DST, %d distinct rules (2 made up), %ld instants checked against the old in_dst\n", g_nzones, g_nrules, g_instants);
    return report("tz_fast");
}
