// tz.h - time zones: the one zone engine. A POSIX TZ rule per zone, transitions computed on demand,
// and for a server every zone's whole history, compiled in from the same pinned tzdata.
//
// A zone is its IANA name, one rule string and an optional history (tz_hist below). The rule is the
// footer of the zone's TZif file (RFC 8536 section 3.3), POSIX TZ with RFC 8536's two extensions:
//
//     std offset [dst [offset] [,start[/time],end[/time]]]
//
//   * names are plain (CET) or quoted (<+08>);
//   * offsets are [+-]hh[:mm[:ss]] with POSIX's inverted sign (EST5 is UTC-5);
//   * dates are Mm.w.d (day d of week w of month m, w = 5 the last), Jn (1..365, February 29 never
//     counted) or n (0..365);
//   * times are [+-]hh[:mm[:ss]] with hours -167..167 (tzdata writes /25 and /-1), default 02:00;
//   * a rule with no DST part is a fixed offset. A DST part with no dates takes the POSIX default
//     dates (M3.2.0, M11.1.0); lib/tz/tzdb.tsv never holds that form.
//
// The history is the zone file's transitions (UTC seconds), the type each one starts and the types
// (an offset in seconds, since a local mean time has seconds; a DST flag; an abbreviation). Before
// the first transition the zone is in type 0 (RFC 8536); between transitions in the type of the last
// one at or before the instant; from the last transition on it follows its rule, through the same rule
// code as a zone without a history. A zone without one is its rule at every instant.
//
// Every number is read by num_parse_i64. Freestanding: no allocation, no libc, no clock and no
// libc time function (core/test/unit_time_gate.c holds that); the time comes from the caller, and the
// history is const data.
//
// WHERE THE ZONES COME FROM. One pinned tzdata release (`make tz-update TZDATA=<dir>`, tools/tz_gen.py)
// writes lib/tz/tzdb.tsv (every zone's rule) and lib/tz/tzhist.c (every zone with its history). A
// product links one of two tables:
//   * APP_TZ_ZONES (a browser page, a small product): cbase.mk writes build/gen/tz_zones.c from tzdb.tsv
//     with exactly the zones the app names, in that order, rules only; the handle is a position in
//     APP_TZ_ZONES. A time before a zone adopted its current rule is computed with today's rule, which
//     can be wrong (New York before 2007): fine for upcoming events, wrong for history.
//   * APP_TZ_HISTORY := 1 (a server): lib/tz/tzhist.c, every zone of the release sorted by name, each
//     with its rule and history; the handle is a position in that table. About 290 KB of a binary.
// The IANA name is a zone's key: tz_find(name) is how an app reaches a zone, and an app stores the
// name, never the index. The index is a handle for one process, valid until the next build.
//
// LOCAL TIME. A local time is a day (days since 1970-01-01) and a minute of that day (0..1439).
//   * In a gap (a local time that never happens) the time moves forward by the gap: 02:30 on the day
//     New York springs forward is 03:30 EDT, 07:30 UTC; 02:30 on 2011-03-27 in Moscow, whose standard
//     offset went from +3 to +4, is 03:30 +4.
//   * In an overlap (a local time that happens twice) the first one is taken, the earlier UTC instant:
//     01:30 on the day New York falls back is 01:30 EDT, 05:30 UTC.
// That is RFC 5545's rule, for the rule's own transitions and the history's alike.
//
// THE STATED LIMITS.
//   * Four zones of tzdata 2026f are not in lib/tz/tzdb.tsv (tools/tz_skip.txt): Asia/Gaza and Asia/Hebron
//     (DST suspended for Ramadan in explicit transitions to 2086) and America/Havana and Cuba (no DST end
//     in 2026), whose files hold transitions their footer rule cannot say. An app that names one in
//     APP_TZ_ZONES is stopped at build time. They are in lib/tz/tzhist.c with those explicit transitions,
//     so APP_TZ_HISTORY answers them right.
//   * Without APP_TZ_HISTORY, past transitions are not represented (above).
#ifndef SHARED_TZ_H
#define SHARED_TZ_H

#include <stdint.h>

#define TZ_ABBR_MAX 8   // an abbreviation and its NUL

// One type of a zone's history (RFC 8536 section 3.2's ttinfo): an offset east of UTC in seconds (a
// local mean time has seconds), whether it is DST, and its abbreviation.
typedef struct {
    int32_t utoff;
    uint8_t isdst;
    char    abbr[TZ_ABBR_MAX];
} tz_type;

// A zone's history: n transitions in UTC seconds, ascending, and the type each one starts. Before at[0]
// the zone is in types[0]; from at[j] to at[j + 1] in types[idx[j]]; from at[n - 1] on, the rule.
typedef struct {
    int32_t        n, ntypes;
    const int64_t *at;
    const uint8_t *idx;
    const tz_type *types;
} tz_hist;

// One end of a DST period.
typedef struct {
    char kind;          // 'M' (m, w, d), 'J' (n: 1..365) or 'N' (n: 0..365)
    int  m, w, d, n;
    int32_t time_s;     // seconds after local midnight, wall clock in force before it; may be negative or past a day
} tz_date;

// A parsed rule. Offsets are seconds east of UTC.
typedef struct {
    char    std[TZ_ABBR_MAX], dst[TZ_ABBR_MAX];
    int32_t std_off, dst_off;
    int     has_dst;
    tz_date start, end;   // the DST period begins at start and ends at end
} tz_rule;

// A zone: what build/gen/tz_zones.c (no history) or lib/tz/tzhist.c (APP_TZ_HISTORY) holds.
typedef struct {
    const char    *name;   // the IANA name
    const char    *rule;   // the POSIX rule
    const tz_hist *hist;   // its history, or NULL: the rule at every instant
    const tz_rule *parsed; // the rule parsed at generation time by tools/tz_rulegen.c, or NULL: tz.c parses `rule` on each
                           // call (a hand-written table, as the tests have, and the oracle of the generated ones)
} tz_zone;

// THE SUPPORTED RANGE. Days (since 1970-01-01) within +-TZ_DAY_LIMIT, about +-5.47 million years: the
// calendar works in 32 bits, and every intermediate of a lookup (a day, a year, a rule's transition, an
// offset either side) fits there with room to spare. tz_utc_ms takes a day in the range, and tz_local,
// tz_offset_s and tz_isdst a UTC instant (ms) within +-TZ_MS_LIMIT, three days more than the range in ms so
// that every answer of tz_utc_ms (a day, a minute and an offset away from its day) is itself in range;
// outside it each returns its error value and writes nothing.
#define TZ_DAY_LIMIT 2000000000
#define TZ_MS_LIMIT  ((int64_t)(TZ_DAY_LIMIT + 3) * 86400000)

// tz_utc_ms answers.
enum { TZ_OK = 0, TZ_GAP = 1, TZ_OVERLAP = 2, TZ_ERR = -1 };

// The zones this build links (build/gen/tz_zones.c, or a test's own).
extern const tz_zone tz_zones[];
extern const int     tz_zone_count;
// tz_find's index: the tz_zone_count positions of tz_zones[] in ascending byte order of their names (strcmp's
// order, case-sensitive), which tz_find binary-searches. Both generators write it beside the table
// (tools/tz_zones.awk, tools/tz_gen.py); the table itself keeps its order, since a handle is a position. A table
// written by hand (a test's) writes its index by hand too.
extern const uint16_t tz_zone_order[];

// The handle of an IANA name, or -1.
int tz_find(const char *name);
// A zone's IANA name and rule string, or NULL for a handle that is not one.
const char *tz_zone_name(int zone);
const char *tz_zone_rule(int zone);

// A local day and minute in a zone to a UTC instant in ms. TZ_OK for a time that happens once,
// TZ_GAP when it fell in a spring-forward gap and was moved forward, TZ_OVERLAP when it happens
// twice and the first was taken; TZ_ERR (nothing written) for a bad zone, a minute outside 0..1439 or a day
// outside +-TZ_DAY_LIMIT.
int tz_utc_ms(int zone, int32_t day, int minute, int64_t *utc_ms);
// A UTC instant (ms) in a zone to its local day, local minute, abbreviation (TZ_ABBR_MAX bytes,
// NUL-terminated) and offset east of UTC in whole minutes. Any output may be NULL. 0, or -1 for a bad zone
// or an instant outside +-TZ_MS_LIMIT.
// (The design gave abbr as const char **: a rule is parsed per call and has no string to point into.)
int tz_local(int zone, int64_t utc_ms, int32_t *day, int *minute, char *abbr, int *offset_min);
// The exact offset east of UTC in seconds at a UTC instant (ms): 0, or -1 (nothing written) for a bad zone or an instant outside +-TZ_MS_LIMIT.
int tz_offset_s(int zone, int64_t utc_ms, int *offset_s);
// Whether a UTC instant (ms) is in DST in a zone: 1 or 0, or -1 for a bad zone or an instant outside +-TZ_MS_LIMIT.
int tz_isdst(int zone, int64_t utc_ms);

// The same two over a parsed rule, and the rule's parts, for the tests and for a caller with a rule in hand.
int tz_rule_parse(const char *rule, tz_rule *out);   // 0, or -1 (out untouched) for text that is not a rule
// The two transitions of `year` in UTC ms: out[0] the start of DST, out[1] its end (in a southern zone
// out[0] is the later one). Returns 2, or 0 for a fixed-offset rule (out untouched).
int tz_rule_transitions(const tz_rule *r, int year, int64_t out[2]);
int tz_rule_utc_ms(const tz_rule *r, int32_t day, int minute, int64_t *utc_ms);
int tz_rule_local(const tz_rule *r, int64_t utc_ms, int32_t *day, int *minute, char *abbr, int *offset_min);

// The proleptic Gregorian calendar (Howard Hinnant's algorithms), days since 1970-01-01.
int32_t tz_days_from_civil(int64_t y, int m, int d);
void    tz_civil_from_days(int64_t days, int64_t *y, int *m, int *d);
// 0 = Sunday .. 6 = Saturday.
int     tz_weekday(int64_t days);

#endif
