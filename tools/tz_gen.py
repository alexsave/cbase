#!/usr/bin/env python3
"""tz_gen.py - lib/tz's data, from a compiled tzdata release (make tz-update TZDATA=<zoneinfo dir>).

Writes three files and stops, naming the zone, on anything lib/tz cannot represent:

  lib/tz/tzdb.tsv            every zone of the release: "name<TAB>rule", the rule the zone's TZif footer
                             holds (RFC 8536 section 3.3), under a header line naming the tzdata version.
  lib/tz/tzhist.c            every zone of the release with its history (APP_TZ_HISTORY): the tz_zones
                             table, sorted by name, each zone's rule and its transitions and types, the
                             trailing transitions the rule reproduces trimmed and identical histories shared.
  lib/tz/test/transitions.tsv  the test oracle, from Python's zoneinfo (not from the C): for each distinct
                             rule, one zone using it and every transition from 2026 to 2050; and for each
                             distinct zone file, every change of offset, DST or abbreviation from 1800 to 2100,
                             and local-time cases at its transitions (local_cases: zoneinfo's fold=0 answer).

Nothing is written until every check has passed: the outputs go to build/tz_gen/ first and are moved
into place last, and the three are each moved atomically, after every check, but not as one set.
The checks, beyond the three refusals below: each zone's rule in tzhist.c equals its
line in the tzdb.tsv just written (the zones tools/tz_skip.txt names are in tzhist.c only); and the
libc differential: tools/tz_libc_oracle.c, built against the new tzhist.c and lib/tz/tz.c, reads every
zone through localtime_r with TZ=":<this zoneinfo dir>/<zone>", the very bytes read here, and any
disagreement in offset, DST or abbreviation (outside its own explicit list) refuses the update.

TZDATA must be main-format compiled tzdata: an IANA release compiled by zic from its main data (not the
rearguard data), or the zoneinfo directory of the PyPI tzdata wheel. Rearguard data (what Apple and Debian-
family systems ship in /usr/share/zoneinfo) is refused, since its footers write Ireland's winter time as
daylight saving (GMT0IST) where tzdata writes the negative DST (IST-1GMT0): the rules would differ from
the pinned release's. The names posixrules, localtime and Factory are not zones and are skipped.

Reading the footers keeps the rules the real database's. Three refusals:

  * rearguard data (above), told by Europe/Dublin's footer, whose DST offset is lower than its standard
    one in main format and higher in rearguard;

  * a footer with a DST part and no dates ("EST5EDT"): tzdata never writes one, and guessing the
    POSIX default dates would be a guess;
  * a zone whose file, after the HORIZON (now, unless --horizon says otherwise), holds an explicit
    transition its footer rule lacks or lacks one its footer rule predicts (a rule change tzdata has
    already scheduled, or a DST it has suspended):
    the footer alone would be wrong until that date, which is the one case lib/tz does not cover.
    A transition before the horizon is past, and "past transitions are not represented" (tz.h) is the
    stated limit; the design said "from the build year onward", which on tzdata 2026f stops on
    Canada/Pacific's change of 2026-03-08 (British Columbia to permanent MST), already past, whose footer
    is right from that day. Those zones are listed on stderr as notes, never silently.

The check uses the rule evaluator below, written here and not shared with lib/tz/tz.c, so a mistake
in one is not a mistake in both. Python is for this one-off tool and for the oracle only: nothing
here ships and no JSON is written.
"""
import argparse
import bisect
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zoneinfo
from datetime import datetime, timedelta, timezone

FROM_YEAR = 2026
TO_YEAR = 2050
HIST_FROM = 1800    # the history oracle's range: every change zoneinfo reports in [1800, 2101)
HIST_TO = 2101
EPOCH_DT = datetime(1970, 1, 1, tzinfo=timezone.utc)


def year_of(t):
    return (EPOCH_DT + timedelta(seconds=t)).year


def die(msg):
    sys.exit("tz_gen: " + msg)


NOT_ZONES = ("posixrules", "localtime", "Factory")   # files of a zoneinfo directory that are not zones: skipped by name


def is_rearguard(dublin_footer):
    """Whether Europe/Dublin's footer is rearguard's. Main format writes Irish Standard Time as the standard
    time and winter as a negative DST (IST-1GMT0,M10.5.0,M3.5.0/1: the DST offset is below the standard one);
    rearguard writes the winter as standard time and summer as DST (GMT0IST,M3.5.0/1,M10.5.0: above)."""
    r = Rule(dublin_footer)
    return bool(r.dst) and r.dst_off > r.std_off


def check_format(root):
    """Refuses a zoneinfo directory that is not main-format tzdata (see the docstring)."""
    p = os.path.join(root, "Europe", "Dublin")
    if not os.path.exists(p):
        die("%s has no Europe/Dublin, so its format cannot be told: TZDATA must be a compiled main-format tzdata zoneinfo directory" % root)
    if is_rearguard(read_tzif(p)[2]):
        die("%s is rearguard-format tzdata (Europe/Dublin's footer has a positive DST): TZDATA must be main-format compiled tzdata, "
            "an IANA release compiled by zic or the PyPI tzdata wheel's zoneinfo directory" % root)


# ---- TZif -----------------------------------------------------------------------------------------

def read_tzif(path):
    """(transitions [(utc_s, utoff, isdst, abbr)], first type (utoff, isdst, abbr), footer) of a v2+ file."""
    b = open(path, "rb").read()
    if b[:4] != b"TZif" or b[4:5] < b"2":
        die("%s is not a TZif version 2 or later file" % path)

    def header(o):
        return struct.unpack(">6l", b[o + 20:o + 44])  # isutcnt isstdcnt leapcnt timecnt typecnt charcnt

    isut, isstd, leap, tim, typ, chars = header(0)
    o = 44 + tim * 4 + tim + typ * 6 + chars + leap * 8 + isstd + isut
    isut, isstd, leap, tim, typ, chars = header(o)
    o += 44
    times = struct.unpack(">%dq" % tim, b[o:o + tim * 8]); o += tim * 8
    idx = b[o:o + tim]; o += tim
    types = [struct.unpack(">lBB", b[o + i * 6:o + i * 6 + 6]) for i in range(typ)]; o += typ * 6
    ab = b[o:o + chars]; o += chars
    o += leap * 12 + isstd + isut
    footer = b[o:].strip(b"\n").decode()

    def info(t):
        off, dst, ai = types[t]
        return (off, dst, ab[ai:ab.index(b"\0", ai)].decode())

    return [(times[i],) + info(idx[i]) for i in range(tim)], info(0), footer


# ---- the rule, evaluated here ---------------------------------------------------------------------

RULE = re.compile(r"""^(?P<std><[A-Za-z0-9+-]+>|[A-Za-z]{3,})(?P<so>[+-]?\d{1,2}(?::\d\d){0,2})
    (?:(?P<dst><[A-Za-z0-9+-]+>|[A-Za-z]{3,})(?P<do>[+-]?\d{1,2}(?::\d\d){0,2})?
       (?:,(?P<s>[^,]+),(?P<e>[^,]+))?)?$""", re.X)


def hms(t):
    sign = -1 if t.startswith("-") else 1
    p = [int(x) for x in t.lstrip("+-").split(":")] + [0, 0]
    return sign * (p[0] * 3600 + p[1] * 60 + p[2])


def abbr(n):
    return n.strip("<>")


class Rule:
    def __init__(self, text):
        m = RULE.match(text)
        if not m:
            die("not a rule: %r" % text)
        self.text = text
        self.std, self.std_off = abbr(m["std"]), -hms(m["so"])
        self.dst = None
        if m["dst"]:
            if not m["s"]:
                die("a rule with a DST part and no dates: %r (tzdata never writes one)" % text)
            self.dst = abbr(m["dst"])
            self.dst_off = -hms(m["do"]) if m["do"] else self.std_off + 3600
            self.start, self.end = self.date(m["s"]), self.date(m["e"])
        for off in (self.std_off, getattr(self, "dst_off", 0)):
            if off % 60:
                die("an offset that is not whole minutes in %r" % text)
        if any(len(a) > 7 for a in (self.std, self.dst or "")):
            die("an abbreviation over 7 characters in %r" % text)

    @staticmethod
    def date(t):
        d, _, tm = t.partition("/")
        return d, hms(tm) if tm else 7200

    def day(self, spec, year):
        d = spec[0]
        if d[0] == "M":
            m, w, wd = (int(x) for x in d[1:].split("."))
            first = datetime(year, m, 1).date().toordinal()
            sun0 = (datetime(year, m, 1).weekday() + 1) % 7
            day = first + (wd - sun0) % 7 + (w - 1) * 7
            nxt = datetime(year + (m == 12), m % 12 + 1, 1).date().toordinal()
            return day - 7 if day >= nxt else day
        jan1 = datetime(year, 1, 1).date().toordinal()
        if d[0] == "J":
            n = int(d[1:])
            return jan1 + n - 1 + (n >= 60 and (year % 4 == 0 and (year % 100 or year % 400 == 0)))
        return jan1 + int(d)

    EPOCH = datetime(1970, 1, 1).date().toordinal()

    def transitions(self, year):
        """UTC seconds of the DST start and end of `year`."""
        s = (self.day(self.start, year) - self.EPOCH) * 86400 + self.start[1] - self.std_off
        e = (self.day(self.end, year) - self.EPOCH) * 86400 + self.end[1] - self.dst_off
        return s, e

    def state(self, t):
        """(utoff, isdst, abbr) at UTC second t."""
        if not self.dst:
            return (self.std_off, 0, self.std)
        y = year_of(t + self.std_off)
        ev = []
        for k in (y - 1, y, y + 1):
            s, e = self.transitions(k)
            ev += [(s, 1), (e, 0)]
        past = [x for x in sorted(ev) if x[0] <= t]
        dst = past[-1][1] if past else 0
        return (self.dst_off, 1, self.dst) if dst else (self.std_off, 0, self.std)


def check_future(zone, trans, first, rule, horizon, notes):
    """None when the footer agrees with the file after the horizon, else the date of the first sample where it does not.

    The samples are the horizon, each explicit transition after it and each transition the footer
    predicts after it, up to the file's last explicit one, each at the instant and a second before:
    a change the file holds and the footer lacks, and one the footer has and the file lacks (a DST
    that tzdata has suspended for a year), both show. Explicit transitions from FROM_YEAR to the horizon
    that the footer lacks are past: notes."""
    times = [t[0] for t in trans]

    def file_state(x):
        i = bisect.bisect_right(times, x)
        return trans[i - 1][1:] if i else first

    lo = datetime(FROM_YEAR, 1, 1, tzinfo=timezone.utc).timestamp()
    for i, (t, off, dst, ab) in enumerate(trans):
        if lo <= t <= horizon and (rule.state(t) != (off, dst, ab) or rule.state(t - 1) != file_state(t - 1)):
            notes.append("%s: explicit transition %s, before the horizon, not in footer %r" % (
                zone, datetime.fromtimestamp(t, timezone.utc).isoformat(), rule.text))
    if not times:
        return None
    last = times[-1]
    samples = {horizon}
    for t in times:
        if t > horizon:
            samples |= {t - 1, t}
    if rule.dst:
        for y in range(datetime.fromtimestamp(horizon, timezone.utc).year - 1, datetime.fromtimestamp(last, timezone.utc).year + 2):
            for x in rule.transitions(y):
                if horizon < x <= last:
                    samples |= {x - 1, x}
    for x in sorted(samples):
        if x >= horizon and x <= last and file_state(x) != rule.state(x):
            return datetime.fromtimestamp(x, timezone.utc).strftime("%Y-%m-%d")
    return None


# ---- the history ----------------------------------------------------------------------------------

UTOFF_MIN, UTOFF_MAX = -89999, 93599   # RFC 8536 section 3.2's range of a type's utoff; -2**31 is never valid, and lib/tz negates offsets

WINDOW_MAX = [0]   # the fullest window of any zone so far, reported at the end

ABBR_OK = re.compile(r"^[A-Za-z0-9+-]{1,7}$")


def trim(zone, trans, first, rule):
    """The transitions lib/tz keeps: the file's, less the trailing ones the footer rule reproduces.

    lib/tz follows the rule from the last kept transition on, so a transition is dropped only when the
    rule equals the file over the whole span before it, back to the transition before (checked at both
    ends of the span and a second either side of each of the rule's own transitions inside it). A zone
    whose rule holds at every instant keeps none."""
    if not trans:
        return []
    if rule.state(trans[-1][0]) != tuple(trans[-1][1:]):
        die("%s: the footer %r disagrees with the file's last transition (RFC 8536 3.3)" % (zone, rule.text))
    k = len(trans)
    while k >= 1:
        if k == 1:
            ok = not rule.dst and rule.state(trans[0][0] - 1) == first
        else:
            a, b, want = trans[k - 2][0], trans[k - 1][0], tuple(trans[k - 2][1:])
            pts = {a, b - 1}
            if rule.dst:
                for y in range(year_of(a) - 1, year_of(b) + 2):
                    for x in rule.transitions(y):
                        pts |= {x - 1, x}
            ok = all(rule.state(x) == want for x in pts if a <= x < b)
        if not ok:
            break
        k -= 1
    return trans[:k]


def window_offsets_limit():
    """TZ_WINDOW_OFFS, read from lib/tz/tz.c, which owns it."""
    src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib", "tz", "tz.c")).read()
    m = re.search(r"^#define TZ_WINDOW_OFFS (\d+)$", src, re.M)
    if not m:
        die("lib/tz/tz.c has no '#define TZ_WINDOW_OFFS n' line")
    return int(m[1])


def window_offsets(at, offs, first_off, rule):
    """The most distinct offsets any window [x, x + 2M] holds, M the largest |offset| of the zone (lib/tz/tz.c's
    local-to-UTC window is [L - M, L + M]): the offset in force at x and the offset each transition in (x, x + 2M]
    starts, with the rule's two once the window reaches past the last transition. at and offs are the
    kept transitions and the offset each starts. The windows that can be fullest begin at a transition, or just
    before the first."""
    m = max([abs(first_off)] + [abs(o) for o in offs] + ([abs(rule.std_off), abs(rule.dst_off)] if rule.dst else [abs(rule.std_off)]))
    worst = 0
    for x, state, k in [(at[0] - 1, first_off, 0)] + [(at[j], offs[j], j + 1) for j in range(len(at))]:
        seen = {state}
        while k < len(at) and at[k] <= x + 2 * m:
            seen.add(offs[k])
            k += 1
        if x + 2 * m > at[-1] and rule.dst:
            seen |= {rule.std_off, rule.dst_off}
        worst = max(worst, len(seen))
    return worst


def history(zone, trans, first, rule):
    """(at, idx, types) of a zone, or None when the rule holds at every instant. Type 0 is the file's."""
    kept = trim(zone, trans, first, rule)
    if not kept:
        return None
    types = [first]
    idx = []
    for t in kept:
        ty = tuple(t[1:])
        if ty not in types:
            types.append(ty)
        idx.append(types.index(ty))
    for off, dst, ab in types:
        if not ABBR_OK.match(ab) or not UTOFF_MIN <= off <= UTOFF_MAX:
            die("%s: a type lib/tz cannot hold: %r" % (zone, (off, dst, ab)))
    if len(types) > 256:
        die("%s: more than 256 types" % zone)
    limit = window_offsets_limit()
    worst = window_offsets([t[0] for t in kept], [t[1] for t in kept], first[0], rule)
    if worst > limit:
        die("%s: a window of its largest offset either side of a local time holds %d distinct offsets, lib/tz/tz.c keeps %d (TZ_WINDOW_OFFS)" % (zone, worst, limit))
    WINDOW_MAX[0] = max(WINDOW_MAX[0], worst)
    return (tuple(t[0] for t in kept), tuple(idx), tuple(types))


def zone_order(names):
    """tz_find's index (lib/tz/tz.h, tz_zone_order): the positions of names, in ascending byte order of the names
    (C's strcmp, case-sensitive). Positions are uint16_t, so a table holds at most 65535 zones."""
    if len(names) > 65535:
        die("%d zones: tz_zone_order holds uint16_t positions, at most 65535" % len(names))
    return sorted(range(len(names)), key=lambda i: names[i].encode())


def rule_initializers(rules):
    """The C initializer of each rule text, from tools/tz_rulegen.c: lib/tz/tz.c's own parser says what a rule means."""
    here = os.path.dirname(os.path.abspath(__file__))
    lib = os.path.join(here, "..", "lib")
    cc = os.environ.get("CC", "cc").split()
    with tempfile.TemporaryDirectory() as work:
        exe = os.path.join(work, "tz_rulegen")
        cmd = cc + ["-std=c11", "-O1", "-Wall", "-Wextra", "-Werror", "-I" + lib, "-o", exe,
                    os.path.join(here, "tz_rulegen.c"), os.path.join(lib, "tz", "tz.c")]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode:
            die("tz_rulegen does not build: %s\n%s" % (" ".join(cmd), r.stderr))
        r = subprocess.run([exe], input="".join(x + "\n" for x in rules), capture_output=True, text=True)
        if r.returncode:
            die("tz_rulegen: %s" % r.stderr.strip())
    out = r.stdout.splitlines()
    if len(out) != len(rules):
        die("tz_rulegen wrote %d initializers for %d rules" % (len(out), len(rules)))
    return out


def write_hist(path, ver, table):
    """table: [(name, rule, hist or None)], sorted by name."""
    ids = {}
    out = ["// tzhist.c - written by tools/tz_gen.py from tzdata %s: every zone, its rule and its history (APP_TZ_HISTORY, lib/tz/tz.h)." % ver,
           "// Do not edit: make tz-update TZDATA=<zoneinfo dir> rewrites it.",
           '#include "tz/tz.h"', ""]
    for name, rule, h in table:
        if h is None or h in ids:
            continue
        i = ids[h] = len(ids)
        at, idx, types = h
        out.append("static const int64_t at%d[] = { %s };" % (i, ", ".join("%dLL" % t if t < 0 else "%d" % t for t in at)))
        out.append("static const uint8_t ix%d[] = { %s };" % (i, ", ".join("%d" % x for x in idx)))
        out.append("static const tz_type ty%d[] = { %s };" % (i, ", ".join('{ %d, %d, "%s" }' % ty for ty in types)))
        out.append("static const tz_hist h%d = { %d, %d, at%d, ix%d, ty%d };" % (i, len(at), len(types), i, i, i))
    for name, rule, h in table:
        if '"' in name + rule or "\\" in name + rule:
            die("%s: a quote or backslash cannot go in a C string" % name)
    rules = list(dict.fromkeys(rule for _, rule, _ in table))
    kix = {r: k for k, r in enumerate(rules)}
    for k, init in enumerate(rule_initializers(rules)):
        out.append("static const tz_rule tz_r%d = %s;" % (k, init))
    out.append("")
    out.append("const tz_zone tz_zones[] = {")
    for name, rule, h in table:
        out.append('    { "%s", "%s", %s, &tz_r%d },' % (name, rule, "&h%d" % ids[h] if h is not None else "0", kix[rule]))
    out.append("};")
    out.append("const int tz_zone_count = %d;" % len(table))
    out.append("const uint16_t tz_zone_order[] = { %s };" % ", ".join("%d" % i for i in zone_order([z[0] for z in table])))
    with open(path, "w") as f:
        f.write("\n".join(out) + "\n")
    return len(ids), sum(len(h[0]) for h in ids)


def read_tsv(path):
    """name -> rule, from a tzdb.tsv."""
    out = {}
    for line in open(path):
        if line.startswith("#") or not line.strip():
            continue
        n, _, r = line.rstrip("\n").partition("\t")
        out[n] = r
    return out


def agreement(tsv, table, skip):
    """The disagreements between a tzdb.tsv (name -> rule) and the history table ([(name, rule, hist)]):
    every zone of the table is in the tsv with the same rule, or is one tools/tz_skip.txt leaves out of it;
    every zone of the tsv is in the table."""
    bad = []
    names = set()
    for name, rule, _ in table:
        names.add(name)
        if name in tsv:
            if tsv[name] != rule:
                bad.append("%s: tzhist.c has %r, tzdb.tsv %r" % (name, rule, tsv[name]))
        elif name not in skip:
            bad.append("%s: in tzhist.c, not in tzdb.tsv and not in tz_skip.txt" % name)
    for name in sorted(set(tsv) - names):
        bad.append("%s: in tzdb.tsv, not in tzhist.c" % name)
    return bad


def libc_differential(root, hist_c, work):
    """Build tools/tz_libc_oracle.c against hist_c and run it on the zoneinfo dir root: (status, its output)."""
    here = os.path.dirname(os.path.abspath(__file__))
    lib = os.path.join(here, "..", "lib")
    exe = os.path.join(work, "tz_libc_oracle")
    cc = os.environ.get("CC", "cc").split()
    cmd = cc + ["-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + lib, "-o", exe,
                os.path.join(here, "tz_libc_oracle.c"), os.path.join(lib, "tz", "tz.c"), hist_c]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        die("the libc oracle does not build: %s\n%s" % (" ".join(cmd), r.stderr))
    r = subprocess.run([exe, root], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


# ---- the oracle, from zoneinfo --------------------------------------------------------------------

def zi_state(zi, t):
    d = datetime.fromtimestamp(t, zi)
    return (int(d.utcoffset().total_seconds()), d.tzname())


def zi_transitions(name, y0):
    zi = zoneinfo.ZoneInfo(name)
    lo = int(datetime(y0, 1, 1, tzinfo=timezone.utc).timestamp())
    hi = int(datetime(TO_YEAR + 1, 1, 1, tzinfo=timezone.utc).timestamp())
    out = []
    t = lo
    prev = zi_state(zi, t)
    while t < hi:
        nxt = zi_state(zi, t + 86400)
        if nxt != prev:
            a, b = t, t + 86400  # state(a) == prev, state(b) != prev
            while b - a > 1:
                mid = (a + b) // 2
                if zi_state(zi, mid) == prev:
                    a = mid
                else:
                    b = mid
            out.append((b, prev[0] // 60, nxt[0] // 60, nxt[1]))
            prev = zi_state(zi, b)
            if zi_state(zi, t + 86400) != prev:
                die("%s: two changes in one day near %d" % (name, t))
        t += 86400
    return out


def zi_hist_state(zi, t):
    d = datetime.fromtimestamp(t, zi)
    return (int(d.utcoffset().total_seconds()), 1 if d.dst() else 0, d.tzname())


def zi_history(name, file_times):
    """Every change zoneinfo reports in [HIST_FROM, HIST_TO): (state at HIST_FROM, [(utc_s, state)]).

    The points looked at are a weekly grid and each of the file's own transitions and the second before
    it; between two neighbouring points with different states a binary search finds the change."""
    zi = zoneinfo.ZoneInfo(name)
    lo = int(datetime(HIST_FROM, 1, 1, tzinfo=timezone.utc).timestamp())
    hi = int(datetime(HIST_TO, 1, 1, tzinfo=timezone.utc).timestamp())
    pts = set(range(lo, hi, 7 * 86400)) | {hi - 1}
    for t in file_times:
        if lo < t < hi:
            pts |= {t - 1, t}
    pts = sorted(pts)
    first = prev = zi_hist_state(zi, pts[0])
    out = []
    for a, b in zip(pts, pts[1:]):
        sb = zi_hist_state(zi, b)
        if sb == prev:
            continue
        x, y = a, b
        while y - x > 1:
            mid = (x + y) // 2
            if zi_hist_state(zi, mid) == prev:
                x = mid
            else:
                y = mid
        prev = zi_hist_state(zi, y)
        out.append((y, prev))
        if prev != sb:
            die("%s: two changes between %d and %d" % (name, a, b))
    return first, out


LOCAL_STRIDE = 3   # the local-time oracle keeps one ordinary transition in this many (see local_cases)


def zi_offset(zi, t):
    return int(datetime.fromtimestamp(t, zi).utcoffset().total_seconds())


def zi_local(zi, L):
    """(code, utc_s) of the local second L (a whole minute) by zoneinfo's fold=0 answer, which is RFC 5545's rule:
    a time in a gap is read in the offset before it (so it moves forward by the gap), a time that happens
    twice is the first instant. code: 0 happens once, 1 gap, 2 twice."""
    naive = datetime(1970, 1, 1) + timedelta(seconds=L)
    off0 = int(naive.replace(tzinfo=zi, fold=0).utcoffset().total_seconds())
    off1 = int(naive.replace(tzinfo=zi, fold=1).utcoffset().total_seconds())
    utc = L - off0
    if zi_offset(zi, utc) + utc != L:
        return 1, utc
    return (2 if off1 != off0 else 0), utc


def local_cases(name, file_times, rule, stride):
    """The local-time cases of one zone file: [(L, code, utc_s)], L a whole minute (tz_utc_ms takes minutes).

    At each transition in [HIST_FROM, HIST_TO) (the file's, and the footer rule's after the file's last), t with
    the offset b before and a after: the local second before it (t - 1 + b) and the one after it (t + a + 1), and
    in a gap (a > b, local t + b .. t + a) or an overlap (a < b, local t + a .. t + b) its start, middle and last
    second. Each is floored to its minute. The sample keeps the file under about 2 MB, and is deterministic:
    every `stride`-th transition of a zone, counting from its first, and every transition whose change of
    offset is not nothing or exactly one hour in either direction (the odd ones: half hours, local mean time,
    double summer time). With stride 1 all are kept. A case is (L, code, offset): the UTC second is L - offset."""
    zi = zoneinfo.ZoneInfo(name)
    lo = int(datetime(HIST_FROM, 1, 1, tzinfo=timezone.utc).timestamp())
    hi = int(datetime(HIST_TO, 1, 1, tzinfo=timezone.utc).timestamp())
    trs = {t for t in file_times if lo < t < hi}
    if rule.dst:
        last = file_times[-1] if file_times else lo
        for y in range(max(year_of(last), HIST_FROM), HIST_TO):
            trs |= {x for x in rule.transitions(y) if last < x < hi}
    out = []
    for i, t in enumerate(sorted(trs)):
        b, a = zi_offset(zi, t - 1), zi_offset(zi, t)
        if i % stride and a - b in (0, 3600, -3600):
            continue
        ls = {t - 1 + b, t + a + 1}
        if a != b:
            lo_l, hi_l = (t + b, t + a) if a > b else (t + a, t + b)
            ls |= {lo_l, (lo_l + hi_l) // 2, hi_l - 1}
        for L in sorted(ls):
            L -= L % 60
            code, utc = zi_local(zi, L)
            out.append((L, code, L - utc))
    return sorted(set(out))


# ---- main -----------------------------------------------------------------------------------------

def version(d):
    for f in ("+VERSION", "VERSION"):
        p = os.path.join(d, f)
        if os.path.exists(p):
            return open(p).read().split()[0]
    p = os.path.join(d, "tzdata.zi")
    if os.path.exists(p):
        m = re.match(r"# version (\S+)", open(p).readline())
        if m:
            return m[1]
    die("no +VERSION and no tzdata.zi version line in %s" % d)


def skip_list(path):
    """zone -> why, from tools/tz_skip.txt: zone<TAB>reason, # comments."""
    out = {}
    if os.path.exists(path):
        for line in open(path):
            if line.strip() and not line.startswith("#"):
                z, _, why = line.rstrip("\n").partition("\t")
                out[z] = why
    return out


def tzif_bytes(footer):
    """A TZif version 2 file (a fixture for the self-test): local mean time, one transition at the epoch to the
    state the footer has then, and the footer. The footer rules from then on, as in tzdata's own files."""
    t = 0
    st = Rule(footer).state(t)
    types, chars = [(0, 0, b"LMT"), (st[0], st[1], st[2].encode())], b""
    block = b""
    for off, dst, ab in types:
        block += struct.pack(">lBB", off, dst, len(chars))
        chars += ab + b"\0"
    body = struct.pack(">q", t) + bytes([1]) + block + chars
    head = b"TZif2" + bytes(15) + struct.pack(">6l", 0, 0, 0, 1, 2, len(chars))
    v1 = b"TZif2" + bytes(15) + struct.pack(">6l", 0, 0, 0, 0, 1, 4) + struct.pack(">lBB", 0, 0, 0) + b"LMT\0"
    return v1 + head + body + b"\n" + footer.encode() + b"\n"


def self_test_fixture():
    """The refusals and the skipped names of main(), end to end on a made-up zoneinfo directory: 0, or 1 naming the case."""
    import tempfile
    here = os.path.abspath(__file__)
    with tempfile.TemporaryDirectory() as d:
        def run(root, name):
            out = os.path.join(d, name + "_out")
            cmd = [sys.executable, here, "--zoneinfo", root, "--skip", os.path.join(d, "none"), "--work", os.path.join(out, "w"),
                   "--tzdb", os.path.join(out, "tzdb.tsv"), "--hist", os.path.join(out, "tzhist.c"), "--oracle", os.path.join(out, "o.tsv")]
            r = subprocess.run(cmd, capture_output=True, text=True)
            return r.returncode, r.stdout + r.stderr, out

        def zoneinfo_dir(name, dublin):
            root = os.path.join(d, name)
            os.makedirs(os.path.join(root, "Europe"))
            with open(os.path.join(root, "+VERSION"), "w") as f:
                f.write("2099z\n")
            with open(os.path.join(root, "Europe", "Dublin"), "wb") as f:
                f.write(tzif_bytes(dublin))
            for n in NOT_ZONES:   # real zoneinfo directories hold these, and none is a zone
                with open(os.path.join(root, n), "wb") as f:
                    f.write(tzif_bytes("UTC0"))
            return root

        rc, out, wrote = run(zoneinfo_dir("rear", "GMT0IST,M3.5.0/1,M10.5.0"), "rear")
        if rc == 0 or "rearguard" not in out or os.path.exists(wrote):
            print("tz_gen self-test: rearguard data is not refused with nothing written: status %d: %s" % (rc, out.strip()[:300]))
            return 1
        rc, out, wrote = run(os.path.join(d, "empty"), "nodublin")
        if rc == 0 or "Europe/Dublin" not in out:
            print("tz_gen self-test: a directory with no Europe/Dublin is not refused: status %d: %s" % (rc, out.strip()[:300]))
            return 1
        rc, out, wrote = run(zoneinfo_dir("main", "IST-1GMT0,M10.5.0,M3.5.0/1"), "main")
        names = [l.split("\t")[0] for l in open(os.path.join(wrote, "tzdb.tsv")) if l[0] != "#"] if rc == 0 else None
        if rc or names != ["Europe/Dublin"]:
            print("tz_gen self-test: main-format data with posixrules, localtime and Factory beside the zones: status %d, zones %s: %s" % (rc, names, out.strip()[:300]))
            return 1
    return 0


def self_test():
    """The agreement check against made-up tables (tools/tz_zones_test.sh runs it): 0, or 1 naming the case."""
    t = [("A/B", "EST5", None), ("C/D", "CET-1CEST,M3.5.0,M10.5.0/3", None), ("Asia/Gaza", "EET-2", None)]
    cases = [
        ("agreeing", {"A/B": "EST5", "C/D": "CET-1CEST,M3.5.0,M10.5.0/3"}, t, {"Asia/Gaza": ""}, 0),
        ("a rule that differs", {"A/B": "EST5", "C/D": "CET-1CEST,M3.5.0,M10.5.0/2"}, t, {"Asia/Gaza": ""}, 1),
        ("a zone of the table missing from the tsv", {"A/B": "EST5"}, t, {"Asia/Gaza": ""}, 1),
        ("a skipped zone not listed", {"A/B": "EST5", "C/D": "CET-1CEST,M3.5.0,M10.5.0/3"}, t, {}, 1),
        ("a zone of the tsv missing from the table", {"A/B": "EST5", "C/D": "CET-1CEST,M3.5.0,M10.5.0/3", "E/F": "UTC0"}, t, {"Asia/Gaza": ""}, 1),
    ]
    for what, tsv, table, skip, want in cases:
        got = len(agreement(tsv, table, skip))
        if got != want:
            print("tz_gen self-test: %s: %d disagreements, want %d" % (what, got, want))
            return 1
    cases = [("main format", "IST-1GMT0,M10.5.0,M3.5.0/1", False), ("rearguard", "GMT0IST,M3.5.0/1,M10.5.0", True)]
    for what, footer, want in cases:
        if is_rearguard(footer) != want:
            print("tz_gen self-test: %s: is_rearguard is %s, want %s" % (what, not want, want))
            return 1
    # a window of 17 offsets a minute apart is over the limit of 16, one of 16 is not
    fixed = Rule("CCC-0:15")
    for n, want in ((15, 16), (16, 17)):
        got = window_offsets([1000000 + 60 * i for i in range(n)], [60 * (i + 1) for i in range(n)], 0, fixed)
        if got != want:
            print("tz_gen self-test: %d transitions inside one window: %d offsets counted, want %d" % (n, got, want))
            return 1
    for off, ok in ((-89999, True), (93599, True), (-90000, False), (93600, False), (-2**31, False), (2**31 - 1, False)):
        try:
            history("Test/Utoff", [(1000000, off, 0, "AAA"), (2000000, 0, 0, "XXX")], (0, 0, "LMT"), Rule("XXX0"))
            took = True
        except SystemExit:
            took = False
        if took != ok:
            print("tz_gen self-test: a type with utoff %d is %s, want %s" % (off, "taken" if took else "refused", "taken" if ok else "refused"))
            return 1
    over = [(1000000 + 60 * i, 60 * (i + 1), 0, "T%d" % i) for i in range(16)] + [(1000960, 1020, 0, "CCC")]
    try:
        history("Test/Many", over, (0, 0, "LMT"), Rule("CCC-0:17"))
        print("tz_gen self-test: a zone with 18 offsets in one window is not refused")
        return 1
    except SystemExit as e:
        if "TZ_WINDOW_OFFS" not in str(e):
            print("tz_gen self-test: the refusal of 18 offsets in one window says: %s" % e)
            return 1
    if window_offsets([0, 1500], [1000, 500], 0, Rule("CCC0")) != 3:
        print("tz_gen self-test: a window is not twice the largest offset wide")
        return 1
    if window_offsets([0, 10 ** 9], [3600, 0], 0, Rule("CCC0")) != 2:
        print("tz_gen self-test: two windows far apart are not counted apart")
        return 1
    for names, want in ((["b", "a", "c"], [1, 0, 2]), (["Etc/UTC", "EST5EDT", "Egypt"], [1, 2, 0]), (["ab", "a", "B"], [2, 1, 0])):
        if zone_order(names) != want:
            print("tz_gen self-test: zone_order(%r) is %r, want %r (byte order, case-sensitive)" % (names, zone_order(names), want))
            return 1
    if self_test_fixture():
        return 1
    print("tz_gen self-test: ok")
    return 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--zoneinfo", required=True, help="a compiled MAIN-format tzdata release's zoneinfo directory (an IANA release through zic, or "
                    "the PyPI tzdata wheel's zoneinfo); rearguard data, as Apple ships, is refused")
    ap.add_argument("--tzdb", default="lib/tz/tzdb.tsv")
    ap.add_argument("--hist", default="lib/tz/tzhist.c")
    ap.add_argument("--oracle", default="lib/tz/test/transitions.tsv")
    ap.add_argument("--skip", default="tools/tz_skip.txt", help="zones deliberately left out of tzdb.tsv (see below)")
    ap.add_argument("--work", default="build/tz_gen", help="where the outputs wait for the checks")
    ap.add_argument("--horizon", type=float, default=None, help="UTC seconds: explicit transitions after it must be in the footer (default now)")
    a = ap.parse_args()
    horizon = a.horizon if a.horizon is not None else datetime.now(timezone.utc).timestamp()
    notes = []
    root = os.path.abspath(a.zoneinfo)
    check_format(root)
    ver = version(root)
    zones = {}
    scheduled = {}     # zone -> the date of its first explicit transition the footer does not reproduce
    windowed = {}      # zone -> the first year the oracle may read from it (its file holds earlier changes the footer lacks)
    every = {}         # zone -> (footer, history or None, file times), every zone of the release
    by_bytes = {}      # a file's bytes -> the zones that are that file
    for r, ds, fs in os.walk(root):
        ds[:] = [d for d in ds if d not in ("posix", "right")]
        for f in fs:
            p = os.path.join(r, f)
            if f in NOT_ZONES and r == root or open(p, "rb").read(4) != b"TZif":
                continue
            name = os.path.relpath(p, root).replace(os.sep, "/")
            trans, first, footer = read_tzif(p)
            if not footer:
                die("%s: no footer rule" % name)
            rule = Rule(footer)
            every[name] = (footer, history(name, trans, first, rule), [t[0] for t in trans])
            by_bytes.setdefault(open(p, "rb").read(), []).append(name)
            n0 = len(notes)
            first_sched = check_future(name, trans, first, rule, horizon, notes)
            if len(notes) > n0:   # past changes the footer lacks: the oracle reads this zone only after them
                windowed[name] = max(int(x.split("transition ")[1][:4]) for x in notes[n0:]) + 1
            if first_sched:
                scheduled[name] = first_sched
                continue
            zones[name] = footer
    skip = skip_list(a.skip)
    unlisted = sorted(set(scheduled) - set(skip))
    if unlisted:
        die("these zones disagree with their footer rule after the horizon (an explicit transition it lacks, or one it "
            "predicts that the file lacks: a rule change tzdata has already scheduled), so the footer alone would be wrong from that date: "
            "%s. List a zone in %s to leave it out of tzdb.tsv (it stays in tzhist.c, with its explicit transitions), or stop here."
            % ("; ".join("%s from %s" % (n, scheduled[n]) for n in unlisted), a.skip))
    stale = sorted(set(skip) - set(scheduled))
    if stale:
        die("%s lists %s, which agree with their footers now: remove the line" % (a.skip, ", ".join(stale)))

    work = os.path.abspath(a.work)
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    w_tzdb, w_hist, w_oracle = (os.path.join(work, os.path.basename(x)) for x in (a.tzdb, a.hist, a.oracle))
    with open(w_tzdb, "w") as f:
        f.write("# tzdata %s: name<TAB>rule, the TZif footer of each zone (tools/tz_gen.py)\n" % ver)
        if skip:
            f.write("# left out, for an explicit transition the footer does not reproduce (tools/tz_skip.txt): %s\n" % " ".join(sorted(skip)))
        for n in sorted(zones):
            f.write("%s\t%s\n" % (n, zones[n]))
    table = [(n, every[n][0], every[n][1]) for n in sorted(every)]
    nhist, ntrans = write_hist(w_hist, ver, table)
    bad = agreement(read_tsv(w_tzdb), table, skip)
    if bad:
        die("tzhist.c and tzdb.tsv disagree, nothing written:\n  " + "\n  ".join(bad))
    rc, out = libc_differential(root, w_hist, work)
    if rc:
        die("libc reads %s differently from lib/tz with the new history, nothing written:\n%s" % (root, out))
    print(out.strip())

    zoneinfo.reset_tzpath(to=[root])
    by_rule = {}
    tab = os.path.join(root, "zone.tab")   # the canonical zones witness a rule before a backward link does
    canon = {l.split("\t")[2] for l in open(tab) if l[0] != "#"} if os.path.exists(tab) else set()
    for n in sorted(zones, key=lambda n: (n not in canon, n)):
        if n in windowed and zones[n] in by_rule:
            continue
        if n not in windowed and by_rule.get(zones[n], ("", 0))[1] > FROM_YEAR:
            by_rule[zones[n]] = (n, FROM_YEAR)   # a zone read from the whole window is the better witness
        by_rule.setdefault(zones[n], (n, windowed.get(n, FROM_YEAR)))
    with open(w_oracle, "w") as f:
        f.write("# tzdata %s, zoneinfo's transitions %d..%d: Z zone rule first_year, then T utc_s offset_before_min offset_after_min abbr_after (tools/tz_gen.py)\n"
                % (ver, FROM_YEAR, TO_YEAR))
        for rule in sorted(by_rule):
            zone, y0 = by_rule[rule]
            f.write("Z\t%s\t%s\t%d\n" % (zone, rule, y0))
            for t, b, af, ab in zi_transitions(zone, y0):
                f.write("T\t%d\t%d\t%d\t%s\n" % (t, b, af, ab))
        f.write("# tzdata %s, zoneinfo's history %d..%d of every distinct zone file: H zone; S utc_offset_s isdst abbr, its states "
                "numbered from 0; I the state at %d-01-01 00:00 UTC; C seconds since the previous change (the first: since then) "
                "and the state it changes to; A zone zone2, a zone whose file has the same bytes as zone2's (tools/tz_gen.py)\n"
                % (ver, HIST_FROM, HIST_TO - 1, HIST_FROM))
        aliases = []
        groups = sorted((sorted(ns, key=lambda n: (n not in canon, n)) for ns in by_bytes.values()), key=lambda g: g[0])
        for g in groups:
            zone = g[0]
            aliases += [(n, zone) for n in g[1:]]
            first, changes = zi_history(zone, every[zone][2])
            states = [first]
            for _, st in changes:
                if st not in states:
                    states.append(st)
            f.write("H\t%s\n" % zone)
            for st in states:
                f.write("S\t%d\t%d\t%s\n" % st)
            f.write("I\t0\n")
            prev = int(datetime(HIST_FROM, 1, 1, tzinfo=timezone.utc).timestamp())
            for t, st in changes:
                f.write("C\t%d\t%d\n" % (t - prev, states.index(st)))
                prev = t
        for n, zone in sorted(aliases):
            f.write("A\t%s\t%s\n" % (n, zone))
        f.write("# tzdata %s, zoneinfo's local times of every distinct zone file (RFC 5545's rule, fold=0): U zone; L local_s code offset_s, "
                "a local time (a whole minute, seconds since 1970-01-01 00:00 local) at a transition of %d..%d, its code (0 once, "
                "1 gap, 2 twice) and the offset its answer is read in: UTC = local - offset (tools/tz_gen.py local_cases, every %d-th ordinary transition)\n"
                % (ver, HIST_FROM, HIST_TO - 1, LOCAL_STRIDE))
        for g in groups:
            f.write("U\t%s\n" % g[0])
            for L, code, off in local_cases(g[0], every[g[0]][2], Rule(every[g[0]][0]), LOCAL_STRIDE):
                f.write("L\t%d\t%d\t%d\n" % (L, code, off))

    for src, dst in ((w_tzdb, a.tzdb), (w_hist, a.hist), (w_oracle, a.oracle)):
        os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
        shutil.move(src, dst)
    for n in notes:
        print("tz_gen: note:", n, file=sys.stderr)
    print("tz_gen: tzdata %s: %d zones in tzdb.tsv, %d distinct rules, %d rule bytes; %d zones in tzhist.c, %d distinct histories, %d transitions; "
          "the fullest local-time window holds %d offsets (limit %d)"
          % (ver, len(zones), len(by_rule), sum(len(r) for r in by_rule), len(table), nhist, ntrans, WINDOW_MAX[0], window_offsets_limit()))


if __name__ == "__main__":
    main()
