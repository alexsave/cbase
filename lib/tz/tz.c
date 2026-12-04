// tz.c - time zones from one POSIX TZ rule per zone (tz.h says the format and the semantics).
//
// A rule is parsed on each call (a few dozen bytes of text), and the two transitions of a year are
// computed on demand from the calendar, only those an answer needs, on the caller's stack (`years`
// below). Whether an instant is in DST is decided by the last of the transitions
// of the year before, of, and after the instant's year at or before it, which holds for a southern zone
// (DST spans New Year) and for a /time that pushes a transition out of its own year alike.
#include "tz.h"
#include "../num_parse.h"

// ---- the calendar -------------------------------------------------------------------------------

static int64_t fdiv(int64_t a, int64_t d)
{
    int64_t q = a / d;
    return (a % d != 0 && ((a < 0) != (d < 0))) ? q - 1 : q;
}

// Hinnant's civil-date algorithms in 32 bits (days within +-5.8 million years), which keeps the
// divisions by constants cheap.
int32_t tz_days_from_civil(int64_t y64, int m, int d)
{
    int32_t y = (int32_t)y64 - (m <= 2);
    int32_t era = (y >= 0 ? y : y - 399) / 400;
    uint32_t yoe = (uint32_t)(y - era * 400);
    uint32_t doy = (uint32_t)((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1);
    uint32_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int32_t)doe - 719468;
}

void tz_civil_from_days(int64_t days, int64_t *y, int *m, int *d)
{
    int32_t z = (int32_t)days + 719468;
    int32_t era = (z >= 0 ? z : z - 146096) / 146097;
    uint32_t doe = (uint32_t)(z - era * 146097);
    uint32_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    uint32_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    uint32_t mp = (5 * doy + 2) / 153;
    *d = (int)(doy - (153 * mp + 2) / 5 + 1);
    *m = (int)(mp < 10 ? mp + 3 : mp - 9);
    *y = (int64_t)yoe + (int64_t)era * 400 + (*m <= 2);
}

int tz_weekday(int64_t days) { return (int)(((days + 4) % 7 + 7) % 7); }   // 1970-01-01 was a Thursday

static int leap(int64_t y) { return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; }

static int month_days(int64_t y, int m)
{
    static const unsigned char D[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    return D[m - 1] + (m == 2 && leap(y));
}

// ---- the parser ---------------------------------------------------------------------------------

// min..max decimal digits at *pp, in lo..hi, through num_parse_i64.
static __attribute__((noinline)) int digits(const char **pp, int min, int max, int64_t lo, int64_t hi, int64_t *out)
{
    const char *s = *pp;
    int n = 0;
    while (n < max && s[n] >= '0' && s[n] <= '9') n++;
    if (n < min || !num_parse_i64(s, (size_t)n, lo, hi, out)) return -1;
    *pp = s + n;
    return 0;
}

// [+-]hh[:mm[:ss]], hours 0..hmax, to signed seconds.
static int hms(const char **pp, int hmax, int32_t *out)
{
    const char *s = *pp;
    int neg = 0;
    int64_t h, m = 0, sec = 0;
    if (*s == '+' || *s == '-') neg = *s++ == '-';
    if (digits(&s, 1, 3, 0, hmax, &h)) return -1;
    if (*s == ':') {
        s++;
        if (digits(&s, 2, 2, 0, 59, &m)) return -1;
        if (*s == ':') {
            s++;
            if (digits(&s, 2, 2, 0, 59, &sec)) return -1;
        }
    }
    int64_t v = h * 3600 + m * 60 + sec;
    *out = (int32_t)(neg ? -v : v);
    *pp = s;
    return 0;
}

static int letter(char c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }
static int quoted_char(char c) { return letter(c) || (c >= '0' && c <= '9') || c == '+' || c == '-'; }

// A name: three or more letters, or one or more of letters, digits, '+' and '-' between '<' and '>'.
static int name(const char **pp, char *out)
{
    const char *s = *pp + (**pp == '<');
    int quoted = s != *pp, n = 0;
    while (quoted ? quoted_char(s[n]) : letter(s[n])) n++;
    if (n >= TZ_ABBR_MAX || (quoted ? n < 1 || s[n] != '>' : n < 3)) return -1;
    for (int i = 0; i < n; i++) out[i] = s[i];
    out[n] = 0;
    *pp = s + n + quoted;
    return 0;
}

// Mm.w.d, Jn or n, then an optional /time (default 02:00).
static int date(const char **pp, tz_date *o)
{
    const char *s = *pp;
    int64_t a = 0, b = 0, c = 0;
    o->m = o->w = o->d = o->n = 0;
    if (*s == 'M') {
        s++;
        if (digits(&s, 1, 2, 1, 12, &a) || *s++ != '.' || digits(&s, 1, 1, 1, 5, &b) || *s++ != '.' || digits(&s, 1, 1, 0, 6, &c)) return -1;
        o->kind = 'M';
        o->m = (int)a;
        o->w = (int)b;
        o->d = (int)c;
    } else if (*s == 'J') {
        s++;
        if (digits(&s, 1, 3, 1, 365, &a)) return -1;
        o->kind = 'J';
        o->n = (int)a;
    } else {
        if (digits(&s, 1, 3, 0, 365, &a)) return -1;
        o->kind = 'N';
        o->n = (int)a;
    }
    o->time_s = 2 * 3600;
    if (*s == '/') {
        s++;
        if (hms(&s, 167, &o->time_s)) return -1;
    }
    *pp = s;
    return 0;
}

int tz_rule_parse(const char *rule, tz_rule *out)
{
    tz_rule r = { 0 };
    const char *s = rule;
    int32_t v;
    if (!s || name(&s, r.std) || hms(&s, 24, &v)) return -1;
    r.std_off = -v;
    r.dst_off = r.std_off;
    if (*s) {
        r.has_dst = 1;
        if (name(&s, r.dst)) return -1;
        r.dst_off = r.std_off + 3600;
        if (*s && *s != ',') {
            if (hms(&s, 24, &v)) return -1;
            r.dst_off = -v;
        }
        if (!*s) {   // the POSIX default dates
            r.start = (tz_date){ 'M', 3, 2, 0, 0, 2 * 3600 };
            r.end = (tz_date){ 'M', 11, 1, 0, 0, 2 * 3600 };
        } else if (*s++ != ',' || date(&s, &r.start) || *s++ != ',' || date(&s, &r.end) || *s) {
            return -1;
        }
    }
    *out = r;
    return 0;
}

// ---- transitions --------------------------------------------------------------------------------

// The local day (days since the epoch) a date falls on in `year`.
static int32_t date_day(const tz_date *t, int64_t year)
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

// The two transitions of `year` in UTC seconds. The start is read in the standard wall clock, the end in the DST one.
static void year_trans(const tz_rule *r, int64_t year, int64_t s[2])
{
    s[0] = (int64_t)date_day(&r->start, year) * 86400 + r->start.time_s - r->std_off;
    s[1] = (int64_t)date_day(&r->end, year) * 86400 + r->end.time_s - r->dst_off;
}

int tz_rule_transitions(const tz_rule *r, int year, int64_t out[2])
{
    if (!r->has_dst) return 0;
    int64_t s[2];
    year_trans(r, year, s);
    out[0] = s[0] * 1000;
    out[1] = s[1] * 1000;
    return 2;
}

// THE YEARS AROUND AN INSTANT. Whether an instant is in DST is decided by the last of six transitions at or
// before it: the start and the end of DST in the year before, the year of and the year after the instant's
// year (its local standard date's). Most of the six cannot be that last one, which two facts prove without
// computing them:
//   * one kind of transition (a start, or an end) of the year after is at least TZ_YEAR_STEP after the same
//     kind of the year itself, and the year before's at least TZ_YEAR_STEP before it, so a year's
//     transition at or before t that is less than TZ_YEAR_STEP before t leaves the next year's after t;
//   * a year's transition after t leaves only the year before's, at least TZ_YEAR_STEP earlier, which loses
//     to a transition of the other kind already known to be later than that.
// So a `years` computes each transition when first asked for, and an instant in the middle of a northern
// zone's year asks for two (its own year's start and end), one between New Year and the start for four.
// A conversion (tz_rule_utc_ms) reads two instants hours apart in one `years`, and the second instant
// reuses the first's transitions when both are in the same year. It lives on the caller's stack, so each
// call and each thread has its own. lib/tz/tz_fast_test.c holds the old in_dst (all six, every
// time) and checks this one against it.
//
// TZ_YEAR_STEP: the same date of a rule in year Y + 1 falls at least 359 days after its day in year Y (an
// Mm.w.d moves by 365 or 366 days for the first of its month, and by at most 6 days within it, 7 for a
// last week of February that gains or loses February 29 the other way; a Jn or n moves by 364 days or more),
// at the same time of day and offset. 350 days keeps room below that.
#define TZ_YEAR_STEP ((int64_t)350 * 86400)

typedef struct {
    const tz_rule *r;
    int64_t        y;          // the instant's year: s[1]; s[0] is the year before, s[2] the year after
    int64_t        s[3][2];    // [year][0] the start of DST, [year][1] its end, in UTC seconds
    unsigned       have;       // bit i * 2 + k: s[i][k] is computed
} years;

// The local standard year of UTC second t, and its month and day.
static int64_t std_year(const tz_rule *r, int64_t t, int *m, int *d)
{
    int64_t y;
    tz_civil_from_days(fdiv(t + r->std_off, 86400), &y, m, d);
    return y;
}

static void years_at(years *c, const tz_rule *r, int64_t y)
{
    c->r = r;
    c->y = y;
    c->have = 0;
}

// Transition k (0 the start, 1 the end) of the year c->y - 1 + i, as year_trans computes it.
static int64_t trans(years *c, int i, int k)
{
    unsigned bit = 1u << (i * 2 + k);
    if (!(c->have & bit)) {
        const tz_rule *r = c->r;
        const tz_date *dt = k ? &r->end : &r->start;
        c->s[i][k] = (int64_t)date_day(dt, c->y - 1 + i) * 86400 + dt->time_s - (k ? r->dst_off : r->std_off);
        c->have |= bit;
    }
    return c->s[i][k];
}

// Whether the UTC second t, in the year c->y, is in DST: the last transition at or before it starts it or
// ends it. Of two at the same second, the earlier in the order year before, year, year after, and start
// before end within a year, decides (the old loop's strict comparison kept the first it met).
static int dst_at(years *c, int64_t t)
{
    enum { NONE = -1, PENDING = -2 };
    int yi[2];        // per kind: the index of the year of its last transition at or before t, NONE or PENDING
    int64_t v[2] = { 0, 0 };
    for (int k = 0; k < 2; k++) {
        int64_t a = trans(c, 1, k);
        if (a > t) {
            yi[k] = PENDING;   // the year before's, if at or before t; at most a - TZ_YEAR_STEP
        } else if (t - a >= TZ_YEAR_STEP && trans(c, 2, k) <= t) {
            yi[k] = 2;
            v[k] = c->s[2][k];
        } else {
            yi[k] = 1;
            v[k] = a;
        }
    }
    for (int k = 0; k < 2; k++) {
        if (yi[k] != PENDING) continue;
        int j = 1 - k;
        if (yi[j] >= 0 && v[j] > c->s[1][k] - TZ_YEAR_STEP) {
            yi[k] = NONE;   // the other kind's is later than this kind's could be
        } else {
            int64_t b = trans(c, 0, k);
            yi[k] = b <= t ? 0 : NONE;
            v[k] = b;
        }
    }
    if (yi[0] == NONE) return 0;
    if (yi[1] == NONE) return 1;
    if (v[0] != v[1]) return v[0] > v[1];
    return yi[0] <= yi[1];
}

// Whether the UTC second t is in DST.
static int in_dst(const tz_rule *r, int64_t t)
{
    if (!r->has_dst) return 0;
    int m, d;
    years c;
    years_at(&c, r, std_year(r, t, &m, &d));
    return dst_at(&c, t);
}

int tz_rule_utc_ms(const tz_rule *r, int32_t day, int minute, int64_t *utc_ms)
{
    if (minute < 0 || minute > 1439) return TZ_ERR;
    int64_t local = (int64_t)day * 86400 + (int64_t)minute * 60;
    int64_t t = local - r->std_off;
    int rc = TZ_OK;
    if (r->has_dst) {
        int64_t t_dst = local - r->dst_off;
        int m, d;
        years c;
        years_at(&c, r, std_year(r, t, &m, &d));
        int std_ok = !dst_at(&c, t);
        // t_dst's local standard day is `delta` days from t's; within t's month it is in t's year.
        int64_t delta = fdiv(t_dst + r->std_off, 86400) - fdiv(local, 86400);
        if (d + delta < 1 || d + delta > 28) {
            int64_t y2 = std_year(r, t_dst, &m, &d);
            if (y2 != c.y) years_at(&c, r, y2);
        }
        int dst_ok = dst_at(&c, t_dst);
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

// A UTC second and the offset in force to the local day and minute, the offset in minutes and the abbreviation.
static void local_parts(int64_t t, int32_t off, const char *a, int32_t *day, int *minute, char *abbr, int *offset_min)
{
    int64_t local = t + off;
    int64_t days = fdiv(local, 86400);
    if (day) *day = (int32_t)days;
    if (minute) *minute = (int)((local - days * 86400) / 60);
    if (offset_min) *offset_min = off / 60;
    if (abbr) {
        int i = 0;
        for (; a[i]; i++) abbr[i] = a[i];
        abbr[i] = 0;
    }
}

int tz_rule_local(const tz_rule *r, int64_t utc_ms, int32_t *day, int *minute, char *abbr, int *offset_min)
{
    int64_t t = fdiv(utc_ms, 1000);
    int dst = in_dst(r, t);
    local_parts(t, dst ? r->dst_off : r->std_off, dst ? r->dst : r->std, day, minute, abbr, offset_min);
    return 0;
}

// ---- the history --------------------------------------------------------------------------------
//
// A zone with a history (lib/tz/tzhist.c) is in types[0] before its first transition, in the type of
// the last transition at or before an instant up to its last transition, and follows its rule (the
// code above, unchanged) from its last transition on. A zone without one is its rule at every instant.

// What a zone is at one UTC second: its offset, whether it is DST, its abbreviation.
typedef struct {
    int32_t     off;
    int         dst;
    const char *abbr;
} zstate;

// The index of the last transition at or before t, or -1 before the first.
static int32_t last_at(const tz_hist *h, int64_t t)
{
    int32_t lo = 0, hi = h->n;   // at[0..lo) <= t < at[hi..n)
    while (lo < hi) {
        int32_t mid = lo + (hi - lo) / 2;
        if (h->at[mid] <= t) lo = mid + 1;
        else hi = mid;
    }
    return lo - 1;
}

static int has_hist(const tz_hist *h) { return h && h->n > 0; }

// The zone (its history h, its parsed rule r) at UTC second t.
static zstate state_at(const tz_hist *h, const tz_rule *r, int64_t t)
{
    zstate s;
    if (has_hist(h) && t < h->at[h->n - 1]) {
        int32_t j = last_at(h, t);
        const tz_type *ty = &h->types[j < 0 ? 0 : h->idx[j]];
        s.off = ty->utoff;
        s.dst = ty->isdst;
        s.abbr = ty->abbr;
        return s;
    }
    s.dst = in_dst(r, t);
    s.off = s.dst ? r->dst_off : r->std_off;
    s.abbr = s.dst ? r->dst : r->std;
    return s;
}

// The most distinct offsets a window of +-M seconds may hold. tools/tz_gen.py proves no zone of the pinned
// tzdata holds more, and refuses an update where one does; a window that did would be answered from a
// partial list, so it is an error (TZ_ERR from hist_utc_ms) instead: add_off returns TZ_WINDOW_OFFS + 1 for it.
#define TZ_WINDOW_OFFS 16

static int add_off(int32_t *offs, int n, int32_t o)
{
    for (int i = 0; i < n; i++)
        if (offs[i] == o) return n;
    if (n == TZ_WINDOW_OFFS) return n + 1;   // one too many: the caller's count says so
    offs[n++] = o;
    return n;
}

static int32_t iabs32(int32_t v) { return v < 0 ? -v : v; }

// What the walk over a window's transitions gathers: the offsets in force (pass 1), and the first gap
// that holds the local second (pass 2).
typedef struct {
    const tz_hist *h;
    const tz_rule *r;
    int64_t        L;
    int32_t        offs[TZ_WINDOW_OFFS];
    int            n;
    int            have;
    int64_t        gap_t;
} window;

static void note_off(window *w, int64_t at)
{
    if (w->n <= TZ_WINDOW_OFFS) w->n = add_off(w->offs, w->n, state_at(w->h, w->r, at).off);
}

// A gap is a transition whose offset rises across L: the local times at + before .. at + after never
// happen. The zone moves forward by the gap, so L is read in the offset in force before it.
static void note_gap(window *w, int64_t at)
{
    int32_t before = state_at(w->h, w->r, at - 1).off, after = state_at(w->h, w->r, at).off;
    if (w->have || before >= after || at + before > w->L || w->L >= at + after) return;
    w->have = 1;
    w->gap_t = w->L - before;
}

// Calls f for each transition in (lo, hi], earliest first: the file's, then the rule's after the last.
static void walk(window *w, int64_t lo, int64_t hi, void (*f)(window *, int64_t))
{
    const tz_hist *h = w->h;
    const tz_rule *r = w->r;
    int64_t last = h->at[h->n - 1];
    for (int32_t j = last_at(h, lo) + 1; j < h->n && h->at[j] <= hi; j++) f(w, h->at[j]);
    if (hi > last && r->has_dst) {
        int64_t y0, y1;
        int mo, d;
        tz_civil_from_days(fdiv(lo, 86400), &y0, &mo, &d);
        tz_civil_from_days(fdiv(hi, 86400), &y1, &mo, &d);
        for (int64_t y = y0 - 1; y <= y1 + 1; y++) {
            int64_t s[2];
            year_trans(r, y, s);
            if (s[0] > s[1]) { int64_t x = s[0]; s[0] = s[1]; s[1] = x; }   // southern: the end is the earlier
            for (int k = 0; k < 2; k++)
                if (s[k] > last && s[k] > lo && s[k] <= hi) f(w, s[k]);
        }
    }
}

// A local second L to UTC, in a zone with a history. Every solution is t = L - o for an offset o in
// force within [L - M, L + M] (M the zone's largest |offset|) with the zone at offset o at t. One
// solution is TZ_OK; two or more an overlap, which takes the earliest; none a gap, which moves forward
// by the gap: the transition whose offset rises across L (at + before <= L < at + after) says it, and L
// is read in the offset before it. A window wholly at or past the last transition is the rule's, through
// tz_rule_utc_ms, so the rule's years answer as a zone without a history does.
static int hist_utc_ms(const tz_hist *h, const tz_rule *r, int32_t day, int minute, int64_t *utc_ms)
{
    int64_t L = (int64_t)day * 86400 + (int64_t)minute * 60;
    int32_t m = iabs32(r->std_off) > iabs32(r->dst_off) ? iabs32(r->std_off) : iabs32(r->dst_off);
    for (int32_t i = 0; i < h->ntypes; i++)
        if (iabs32(h->types[i].utoff) > m) m = iabs32(h->types[i].utoff);
    int64_t lo = L - m, hi = L + m;
    if (lo >= h->at[h->n - 1]) return tz_rule_utc_ms(r, day, minute, utc_ms);

    // The offsets in force on [lo, hi]: at lo, and from each transition in it, the file's and the rule's.
    window w = { h, r, L, { 0 }, 0, 0, 0 };
    w.n = add_off(w.offs, 0, state_at(h, r, lo).off);
    walk(&w, lo, hi, note_off);
    if (w.n > TZ_WINDOW_OFFS) return TZ_ERR;

    int found = 0;
    int64_t t = 0;
    for (int i = 0; i < w.n; i++) {
        int64_t c = L - w.offs[i];
        if (state_at(h, r, c).off != w.offs[i]) continue;
        if (!found || c < t) t = c;
        found++;
    }
    if (found) {
        *utc_ms = t * 1000;
        return found == 1 ? TZ_OK : TZ_OVERLAP;
    }
    w.gap_t = L - w.offs[0];   // a gap is always found below; this is only the initial value
    walk(&w, lo, hi, note_gap);
    *utc_ms = w.gap_t * 1000;
    return TZ_GAP;
}

// ---- the zones ----------------------------------------------------------------------------------

// strcmp's order, without libc: the first differing byte, as unsigned char, decides; a prefix sorts first.
static int name_cmp(const char *a, const char *b)
{
    while (*a && *a == *b) a++, b++;
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

// A binary search of tz_zone_order (tz.h): about log2(n) name comparisons, against n/2 for a scan.
int tz_find(const char *name)
{
    if (!name) return -1;
    const uint16_t *ord = tz_zone_order;
    int lo = 0, hi = tz_zone_count;   // the names at ord[0..lo) are below name, those at ord[hi..n) not
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (name_cmp(tz_zones[ord[mid]].name, name) < 0) lo = mid + 1;
        else hi = mid;
    }
    return lo < tz_zone_count && name_cmp(tz_zones[ord[lo]].name, name) == 0 ? ord[lo] : -1;
}

// Whether an instant is within the supported range (tz.h): its day fits every 32-bit step of the calendar.
static int in_range(int64_t utc_ms) { return utc_ms >= -TZ_MS_LIMIT && utc_ms <= TZ_MS_LIMIT; }

static const tz_zone *zone_at(int zone) { return zone >= 0 && zone < tz_zone_count ? &tz_zones[zone] : 0; }
const char *tz_zone_name(int zone) { return zone_at(zone) ? tz_zones[zone].name : 0; }
const char *tz_zone_rule(int zone) { return zone_at(zone) ? tz_zones[zone].rule : 0; }

// The zone's rule: its generated parse when it has one, else the text parsed into buf; NULL for text that is not a rule.
static const tz_rule *zone_rule(const tz_zone *z, tz_rule *buf)
{
    if (z->parsed) return z->parsed;
    return tz_rule_parse(z->rule, buf) ? 0 : buf;
}

int tz_utc_ms(int zone, int32_t day, int minute, int64_t *utc_ms)
{
    tz_rule buf;
    const tz_zone *z = zone_at(zone);
    const tz_rule *r;
    if (!z || !utc_ms || minute < 0 || minute > 1439 || day > TZ_DAY_LIMIT || day < -TZ_DAY_LIMIT || !(r = zone_rule(z, &buf))) return TZ_ERR;
    if (!has_hist(z->hist)) return tz_rule_utc_ms(r, day, minute, utc_ms);
    return hist_utc_ms(z->hist, r, day, minute, utc_ms);
}

int tz_local(int zone, int64_t utc_ms, int32_t *day, int *minute, char *abbr, int *offset_min)
{
    tz_rule buf;
    const tz_zone *z = zone_at(zone);
    const tz_rule *r;
    if (!z || !in_range(utc_ms) || !(r = zone_rule(z, &buf))) return -1;
    int64_t t = fdiv(utc_ms, 1000);
    zstate s = state_at(z->hist, r, t);
    local_parts(t, s.off, s.abbr, day, minute, abbr, offset_min);
    return 0;
}

int tz_offset_s(int zone, int64_t utc_ms, int *offset_s)
{
    tz_rule buf;
    const tz_zone *z = zone_at(zone);
    const tz_rule *r;
    if (!z || !offset_s || !in_range(utc_ms) || !(r = zone_rule(z, &buf))) return -1;
    *offset_s = state_at(z->hist, r, fdiv(utc_ms, 1000)).off;
    return 0;
}

int tz_isdst(int zone, int64_t utc_ms)
{
    tz_rule buf;
    const tz_zone *z = zone_at(zone);
    const tz_rule *r;
    if (!z || !in_range(utc_ms) || !(r = zone_rule(z, &buf))) return -1;
    return state_at(z->hist, r, fdiv(utc_ms, 1000)).dst;
}
