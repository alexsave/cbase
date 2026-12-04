/* tz_fast_test.c - lib/tz's two fast paths against the code they replaced, over every zone of the pinned tzdata
 * (lib/tz/tzhist.c, APP_TZ_HISTORY):
 *
 *   tz_find     the binary search over tz_zone_order against the linear scan it replaced (old_find below), for
 *               every zone name and for NEAR_MISSES names one edit from a zone name (a byte changed, the name
 *               cut short or extended), drawn from lib/rng.h under the seed TZ_FAST_SEED; and the index itself:
 *               a permutation of the positions, the names strictly ascending in byte order.
 *   in_dst      the per-call in_dst (tz.c's `years`: only the transitions an answer needs) against the old one
 *               (old_in_dst below, the code as it was, verbatim but for the names), for every zone whose rule has
 *               DST. in_dst reads nothing of a zone but its parsed rule, so the zones are checked through their
 *               distinct rules (190 zones, 29 rules on tzdata 2026f: every zone that shares a rule makes exactly
 *               the calls its rule makes) and NMADE_CHECK made-up ones (Jn and n dates, a southern one, the extreme
 *               hours, ties at New Year, DST across New Year, a day of DST): every hour from 1900-01-01 to
 *               2100-12-31 and the minute before, the second before, the instant, the second after and the minute
 *               after every transition of 1899..2101, the zones interleaved (each instant in every zone in turn),
 *               as an expansion of many series reads them; then each zone alone across every year boundary.
 *   conversions tz_rule_utc_ms against the old one (old_rule_utc_ms: two old_in_dst calls) for every rule, every
 *               minute within 70 minutes and every 10 within 6 hours of each transition of 1850..2150 read as a
 *               local time, and around each local New Year. Then every zone of the table (597) through tz_isdst,
 *               tz_offset_s, tz_local and tz_utc_ms against the old code, near each transition and New Year of
 *               1900..2100, at the edges of the supported range, and at RANDOM_DRAWS random instants and local
 *               minutes drawn from lib/rng.h under TZ_EQUIV_SEED.
 *
 * It includes tz.c itself (in_dst is static there) and links lib/tz/tzhist.c. Exits 1 on any failure. */
#define _POSIX_C_SOURCE 200809L
#include <signal.h>
#include <unistd.h>
#include "tz.c"
#include "../rng.h"
#include "../test/check.h"

#define TZ_FAST_SEED UINT64_C(0x747a5f66696e6431)   /* "tz_find1" */
#define TZ_EQUIV_SEED UINT64_C(0x747a5f6571756976)  /* "tz_equiv": the conversions' random draws */
#define RANDOM_DRAWS 400000
#define NMADE_CHECK  10   /* the made-up rules load_dst_rules adds */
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

static int old_rule_utc_ms(const tz_rule *r, int32_t day, int minute, int64_t *utc_ms)
{
    if (minute < 0 || minute > 1439) return TZ_ERR;
    int64_t local = (int64_t)day * 86400 + (int64_t)minute * 60;
    int64_t t = local - r->std_off;
    int rc = TZ_OK;
    if (r->has_dst) {
        int64_t t_dst = local - r->dst_off;
        int std_ok = !old_in_dst(r, t), dst_ok = old_in_dst(r, t_dst);
        if (std_ok && dst_ok) {          // twice: the earlier instant
            t = t_dst < t ? t_dst : t;
            rc = TZ_OVERLAP;
        } else if (dst_ok) {
            t = t_dst;
        } else if (!std_ok) {            // never: forward by the gap, read in the offset in force before it
            t = local - (r->dst_off < r->std_off ? r->dst_off : r->std_off);
            rc = TZ_GAP;
        }
    }
    *utc_ms = t * 1000;
    return rc;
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

static int same_date(const tz_date *a, const tz_date *b)
{
    return a->kind == b->kind && a->m == b->m && a->w == b->w && a->d == b->d && a->n == b->n && a->time_s == b->time_s;
}

static int same_rule(const tz_rule *a, const tz_rule *b)
{
    return a->std_off == b->std_off && a->dst_off == b->dst_off && same_date(&a->start, &b->start) && same_date(&a->end, &b->end);
}

/* The distinct parsed rules of the zones with DST (what year_trans reads: the offsets and the two dates), and two
 * made-up rules with the dates tzdata 2026f never writes, Jn and n, a southern one among them. */
static void load_dst_rules(void)
{
    static const char *const madeup[] = {
        "AAA3BBB,J60/1,J300/25", "<-05>5<-04>,250/0,40/-1",
        "AAA0BBB,J1/0,J365/25",                                   /* DST all year: each end at the next start, a tie */
        "<+0545>-5:45:30<+0645>-6:45:10,J1/167,300/-167:59:59",   /* the extreme hours, out of their own days */
        "EET-2EEST,M3.4.4/50,M10.4.4/50",
        "AAA0BBB,M2.5.0/-167,M2.5.6/167",                         /* February's last week, a week either way */
        "AAA-12BBB-14,M12.5.0/23,M1.1.0/1",                       /* DST across New Year */
        "AAA12BBB,0/-167,365/167",
        "AAA0BBB-24,M6.1.0,M6.1.1",                               /* a day of DST: t and t_dst a day apart */
        "AAA0BBB-24,J365/23,J1/1",
    };
    enum { NMADE = sizeof madeup / sizeof madeup[0] };
    for (int z = 0; z < tz_zone_count; z++) {
        tz_rule r;
        if (tz_rule_parse(tz_zones[z].rule, &r) || !r.has_dst) continue;
        g_nzones++;
        int i = 0;
        while (i < g_nrules && !same_rule(&g_rules[i], &r)) i++;
        if (i == g_nrules && g_nrules < MAX_DST) g_rules[g_nrules++] = r;
    }
    for (int k = 0; k < NMADE; k++)
        if (tz_rule_parse(madeup[k], &g_rules[g_nrules]) == 0) g_nrules++;
        else fprintf(stderr, "  made-up rule %s does not parse\n", madeup[k]);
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
 * an hour at a time, then the same years backwards. */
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

/* ---- the conversions, over every zone ------------------------------------------------------------------- */

static long g_conversions, g_states, g_hist_windows;

/* tz_rule_utc_ms against the old one (old_rule_utc_ms: the two old_in_dst calls) for local second L, cut to its
 * day and minute. */
static void conv_check(const tz_rule *r, int64_t L, int ri, int *bad)
{
    int64_t days = fdiv(L, 86400);
    if (days > TZ_DAY_LIMIT || days < -TZ_DAY_LIMIT) return;
    int minute = (int)((L - days * 86400) / 60);
    int64_t got = 0, want = 0;
    int rg = tz_rule_utc_ms(r, (int32_t)days, minute, &got), rw = old_rule_utc_ms(r, (int32_t)days, minute, &want);
    if ((rg != rw || got != want) && (*bad)++ < 5)
        fprintf(stderr, "  rule %d day %lld minute %d: tz_rule_utc_ms %d %lld, old %d %lld\n", ri, (long long)days, minute, rg, (long long)got, rw, (long long)want);
    g_conversions++;
}

/* Every distinct rule (and the made-up ones), each transition of 1850..2150 read as a local time: every minute
 * within 70 minutes of it and every 10 minutes within 6 hours, which crosses every gap and overlap; and the
 * local New Year of each of those years, every 30 minutes from Dec 30 20:00 to Jan 2 04:00. */
static void conv_rules(void)
{
    TEST("tz_rule_utc_ms against the old conversion");
    int bad = 0;
    for (int i = 0; i < g_nrules; i++) {
        const tz_rule *r = &g_rules[i];
        for (int64_t y = 1850; y <= 2150; y++) {
            int64_t s[2];
            old_year_trans(r, y, s);
            for (int k = 0; k < 2; k++) {
                int64_t L0 = fdiv(s[k] + r->std_off, 60) * 60;
                for (int64_t m = -360; m <= 360; m += (m >= -70 && m < 70) ? 1 : 10) conv_check(r, L0 + m * 60, i, &bad);
            }
            int64_t ny = (int64_t)tz_days_from_civil(y, 1, 1) * 86400;
            for (int64_t L = ny - 28 * 3600; L <= ny + 28 * 3600 + 4 * 3600; L += 1800) conv_check(r, L, i, &bad);
        }
    }
    CHECK(bad == 0, "every rule converts every local minute near its transitions and New Years as the old conversion");
}

/* What the old code answered for zone z at UTC second t: the history before its last transition (unchanged code,
 * last_at), the old in_dst on its rule from then on. */
static void ref_state(int z, const tz_rule *r, int64_t t, int32_t *off, int *dst, const char **abbr)
{
    const tz_hist *h = tz_zones[z].hist;
    if (has_hist(h) && t < h->at[h->n - 1]) {
        int32_t j = last_at(h, t);
        const tz_type *ty = &h->types[j < 0 ? 0 : h->idx[j]];
        *off = ty->utoff;
        *dst = ty->isdst;
        *abbr = ty->abbr;
        return;
    }
    *dst = old_in_dst(r, t);
    *off = *dst ? r->dst_off : r->std_off;
    *abbr = *dst ? r->dst : r->std;
}

/* tz_isdst, tz_offset_s and tz_local for zone z at UTC second t against ref_state. */
static void state_check(int z, const tz_rule *r, int64_t t, int *bad)
{
    if (t * 1000 > TZ_MS_LIMIT || t * 1000 < -TZ_MS_LIMIT) return;
    int32_t off, d1, d2;
    int dst, m1, m2, o1, o_s = 0;
    const char *ab;
    char a1[TZ_ABBR_MAX];
    ref_state(z, r, t, &off, &dst, &ab);
    int64_t local = t + off, days = fdiv(local, 86400);
    d2 = (int32_t)days;
    m2 = (int)((local - days * 86400) / 60);
    int isd = tz_isdst(z, t * 1000), ro = tz_offset_s(z, t * 1000, &o_s), rl = tz_local(z, t * 1000, &d1, &m1, a1, &o1);
    if ((isd != dst || ro != 0 || o_s != off || rl != 0 || d1 != d2 || m1 != m2 || o1 != off / 60 || strcmp(a1, ab)) && (*bad)++ < 5)
        fprintf(stderr, "  %s at %lld: isdst %d (old %d), offset %d (old %d), local %d %d %s (old %d %d %s)\n", tz_zones[z].name, (long long)t, isd, dst, o_s, off, d1, m1, a1, d2, m2, ab);
    g_states++;
}

/* tz_utc_ms for zone z at local second L against the old conversion, where the rule decides it (the zone has no
 * history, or the window hist_utc_ms reads lies wholly at or past its last transition). Inside a history's
 * window the answer is hist_utc_ms's, whose only changed input is the zone's state, which state_check covers. */
static void utc_check(int z, const tz_rule *r, int64_t L, int *bad)
{
    int64_t days = fdiv(L, 86400);
    if (days > TZ_DAY_LIMIT || days < -TZ_DAY_LIMIT) return;
    const tz_hist *h = tz_zones[z].hist;
    if (has_hist(h)) {
        int32_t m = iabs32(r->std_off) > iabs32(r->dst_off) ? iabs32(r->std_off) : iabs32(r->dst_off);
        for (int32_t i = 0; i < h->ntypes; i++)
            if (iabs32(h->types[i].utoff) > m) m = iabs32(h->types[i].utoff);
        if (L - m < h->at[h->n - 1]) {
            g_hist_windows++;
            return;
        }
    }
    int minute = (int)((L - days * 86400) / 60);
    int64_t got = 0, want = 0;
    int rg = tz_utc_ms(z, (int32_t)days, minute, &got), rw = old_rule_utc_ms(r, (int32_t)days, minute, &want);
    if ((rg != rw || got != want) && (*bad)++ < 5)
        fprintf(stderr, "  %s day %lld minute %d: tz_utc_ms %d %lld, old %d %lld\n", tz_zones[z].name, (long long)days, minute, rg, (long long)got, rw, (long long)want);
    g_conversions++;
}

/* Every zone of the table: each of its rule's transitions of 1900..2100, the instant and 1 s, 1 min, 1 h and 3 h
 * either side, through tz_isdst, tz_offset_s and tz_local; tz_utc_ms at the local time of each, 0, 1, 2, 5, 10,
 * 30, 59, 60, 61, 90, 120 and 180 minutes either side; and the local New Year of each year, every 30 minutes from
 * Dec 31 20:00 to Jan 1 04:00, through all four. */
static void zones_transitions(void)
{
    TEST("every zone near its transitions and New Years");
    static const int64_t around_s[] = { 0, 1, -1, 60, -60, 3600, -3600, 10800, -10800 };
    static const int64_t around_min[] = { 0, 1, 2, 5, 10, 30, 59, 60, 61, 90, 120, 180 };
    int bad_state = 0, bad_utc = 0;
    for (int z = 0; z < tz_zone_count; z++) {
        tz_rule r;
        if (tz_rule_parse(tz_zones[z].rule, &r)) continue;
        for (int64_t y = 1900; y <= 2100; y++) {
            if (r.has_dst) {
                int64_t s[2];
                old_year_trans(&r, y, s);
                for (int k = 0; k < 2; k++) {
                    for (int a = 0; a < 9; a++) state_check(z, &r, s[k] + around_s[a], &bad_state);
                    int64_t L0 = fdiv(s[k] + r.std_off, 60) * 60;
                    for (int a = 0; a < 12; a++) {
                        utc_check(z, &r, L0 + around_min[a] * 60, &bad_utc);
                        if (a) utc_check(z, &r, L0 - around_min[a] * 60, &bad_utc);
                    }
                }
            }
            int64_t ny = (int64_t)tz_days_from_civil(y, 1, 1) * 86400;
            for (int64_t L = ny - 4 * 3600; L <= ny + 4 * 3600; L += 1800) {
                utc_check(z, &r, L, &bad_utc);
                state_check(z, &r, L - r.std_off, &bad_state);
            }
        }
    }
    CHECK(bad_state == 0, "every zone's tz_isdst, tz_offset_s and tz_local near its transitions answer as the old code");
    CHECK(bad_utc == 0, "every zone's tz_utc_ms near its transitions answers as the old conversion");
}

/* Every zone at the edges of the supported range (tz.h): the instants +-TZ_MS_LIMIT and an hour and a day inside,
 * and the days +-TZ_DAY_LIMIT and one inside, at their first and last minute. */
static void zones_range_edges(void)
{
    TEST("every zone at the edges of the supported range");
    int bad_state = 0, bad_utc = 0;
    for (int z = 0; z < tz_zone_count; z++) {
        tz_rule r;
        if (tz_rule_parse(tz_zones[z].rule, &r)) continue;
        for (int sgn = -1; sgn <= 1; sgn += 2) {
            int64_t edge = sgn * (TZ_MS_LIMIT / 1000);
            static const int64_t in[] = { 0, 3600, 86400, 4 * 86400 };
            for (int a = 0; a < 4; a++) state_check(z, &r, edge - sgn * in[a], &bad_state);
            for (int64_t dd = 0; dd <= 1; dd++) {
                int64_t day = sgn * (TZ_DAY_LIMIT - dd);
                utc_check(z, &r, day * 86400, &bad_utc);
                utc_check(z, &r, day * 86400 + 1439 * 60, &bad_utc);
            }
        }
    }
    CHECK(bad_state == 0, "every zone's state at the range edges answers as the old code");
    CHECK(bad_utc == 0, "every zone's tz_utc_ms at the range edges answers as the old conversion");
}

/* RANDOM_DRAWS (zone, instant) and (zone, local minute) pairs from lib/rng.h under TZ_EQUIV_SEED: half over the
 * whole supported range, half over 1800..2200. */
static void zones_random(void)
{
    TEST("every zone at random instants");
    uint64_t rng = TZ_EQUIV_SEED;
    int bad_state = 0, bad_utc = 0;
    const int64_t lo = (int64_t)tz_days_from_civil(1800, 1, 1) * 86400, span = (int64_t)tz_days_from_civil(2200, 1, 1) * 86400 - lo;
    const int64_t wide = TZ_MS_LIMIT / 1000, wide_days = TZ_DAY_LIMIT;
    for (long i = 0; i < RANDOM_DRAWS; i++) {
        int z = (int)(rng_splitmix64(&rng) % (uint64_t)tz_zone_count);
        tz_rule r;
        if (tz_rule_parse(tz_zones[z].rule, &r)) continue;
        uint64_t a = rng_splitmix64(&rng), b = rng_splitmix64(&rng);
        if (i & 1) {
            state_check(z, &r, (int64_t)(a % (uint64_t)(2 * wide + 1)) - wide, &bad_state);
            utc_check(z, &r, ((int64_t)(b % (uint64_t)(2 * wide_days + 1)) - wide_days) * 86400 + (int64_t)(a % 1440) * 60, &bad_utc);
        } else {
            state_check(z, &r, lo + (int64_t)(a % (uint64_t)span), &bad_state);
            utc_check(z, &r, lo + (int64_t)(b % (uint64_t)span) / 60 * 60, &bad_utc);
        }
    }
    CHECK(bad_state == 0, "every random instant's state answers as the old code");
    CHECK(bad_utc == 0, "every random local minute's tz_utc_ms answers as the old conversion");
}

/* Every zone of the generated table carries its rule parsed (tools/tz_rulegen.c), equal to what tz_rule_parse reads of
 * its text, field by field; zone_rule hands that one out. A zone without one is parsed from its text on the call. */
static void parsed_rules(void)
{
    TEST("parsed rules");
    int missing = 0, differ = 0, not_used = 0;
    for (int i = 0; i < tz_zone_count; i++) {
        const tz_zone *z = &tz_zones[i];
        tz_rule r, buf;
        if (tz_rule_parse(z->rule, &r)) { differ++; continue; }
        const tz_rule *p = z->parsed;
        if (!p) { missing++; continue; }
        if (strcmp(p->std, r.std) || strcmp(p->dst, r.dst) || p->std_off != r.std_off || p->dst_off != r.dst_off || p->has_dst != r.has_dst
            || !same_date(&p->start, &r.start) || !same_date(&p->end, &r.end)) differ++;
        if (zone_rule(z, &buf) != p) not_used++;
    }
    CHECK(missing == 0, "every zone of the table has a parsed rule (%d have none)", missing);
    CHECK(differ == 0, "every parsed rule equals tz_rule_parse of its text (%d differ)", differ);
    CHECK(not_used == 0, "zone_rule hands out the parsed rule (%d zones parsed again)", not_used);
    tz_zone bare = { "Test/Bare", "EST5EDT,M3.2.0,M11.1.0", 0, 0 }, junk = { "Test/Junk", "not a rule", 0, 0 };
    tz_rule buf;
    CHECK(zone_rule(&bare, &buf) == &buf && buf.std_off == -18000 && buf.dst_off == -14400 && buf.has_dst, "a zone with no parsed rule is parsed from its text");
    CHECK(zone_rule(&junk, &buf) == NULL, "a zone whose text is not a rule has none");
}

int main(void)
{
    parsed_rules();
    signal(SIGALRM, find_hung);
    alarm(20);
    find_index();
    find_every_name();
    find_near_misses();
    alarm(0);

    load_dst_rules();
    TEST("in_dst zones");
    CHECK(g_nzones > 150 && g_nrules > 20 + NMADE_CHECK, "the table holds the zones with DST and their rules, and every made-up one parses");
    dst_hourly();
    dst_transitions();
    dst_year_boundaries();
    conv_rules();
    zones_transitions();
    zones_range_edges();
    zones_random();
    printf("tz_fast: %d zones with DST, %d distinct rules (%d made up), %ld instants checked against the old in_dst\n", g_nzones, g_nrules, NMADE_CHECK, g_instants);
    printf("tz_fast: %d zones, %ld conversions and %ld states checked against the old code (%ld local times inside a history's window left to hist_utc_ms)\n", tz_zone_count, g_conversions, g_states, g_hist_windows);
    return report("tz_fast");
}
