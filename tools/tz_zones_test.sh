#!/usr/bin/env bash
# tz_zones_test.sh - tools/tz_zones.awk, which cbase.mk runs to write an app's build/gen/tz_zones.c from
# lib/tz/tzdb.tsv: exactly the named zones, in the order named, with the rules the tsv holds, and tz_find's index
# (tz_zone_order: the positions in strcmp's order of the names, in any locale); a name the
# tsv does not hold, a name twice, and an empty list each stop it (status 1, the zone named on stderr, no
# output); and the file it writes compiles with lib/tz, which answers tz_find by position.
# Then the two refusals of `make tz-update` (tools/tz_gen.py): its check that tzhist.c and tzdb.tsv agree
# (tz_gen.py --self-test), and the libc differential (tools/tz_libc_oracle.c) against the machine's
# /usr/share/zoneinfo (the tzdata package; CI installs it): a table that agrees passes, a zone whose rule
# alone misreads its past (New York without its history) and a zone with no file are refused, named.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
t="$(mktemp -d)"
trap 'rm -rf "$t"' EXIT
fail() { echo "tz_zones_test: $*" >&2; exit 1; }
cc="${CC:-cc}"
$cc -std=c11 -Wall -Wextra -Werror -I"$root/lib" -o "$t/tz_rulegen" "$root/tools/tz_rulegen.c" "$root/lib/tz/tz.c"
gen() { bash "$root/tools/tz_zones.sh" "$1" "$root/lib/tz/tzdb.tsv" "$t/tz_rulegen"; }

zones='Europe/Oslo America/New_York Asia/Seoul'
gen "$zones" > "$t/z.c"
got="$(grep -c '^    { "' "$t/z.c")"
[ "$got" = 3 ] || fail "three zones asked, $got written"
order="$(grep '^    { "' "$t/z.c" | sed 's/^    { "\([^"]*\)".*/\1/' | tr '\n' ' ')"
[ "$order" = "Europe/Oslo America/New_York Asia/Seoul " ] || fail "the order named is not kept: [$order]"
grep -q '{ "Europe/Oslo", "CET-1CEST,M3.5.0,M10.5.0/3", 0, &tz_r0 },' "$t/z.c" || fail "Oslo's rule is not the tsv's"
grep -q '{ "Asia/Seoul", "KST-9", 0, &tz_r2 },' "$t/z.c" || fail "Seoul's rule is not the tsv's"
grep -q '^const int tz_zone_count = 3;$' "$t/z.c" || fail "the count is not 3"
grep -q '^const uint16_t tz_zone_order\[\] = { 1, 2, 0 };$' "$t/z.c" || fail "tz_find's index is not the byte order of the names: $(grep tz_zone_order "$t/z.c")"
# byte order, case-sensitive, whatever the locale (C, and the machine's first UTF-8 one): 'S' (0x53) sorts before
# 'g' (0x67) and 't' (0x74), a prefix first
for loc in C $(locale -a 2>/dev/null | grep -i -m1 'utf-*8' || true); do
  o="$(LC_ALL=$loc gen 'Etc/UTC Egypt EST5EDT Etc/GMT Etc/GMT+1 Europe/Oslo' 2>/dev/null | grep tz_zone_order)"
  [ "$o" = 'const uint16_t tz_zone_order[] = { 2, 1, 3, 4, 0, 5 };' ] || fail "LC_ALL=$loc: the index is not strcmp's order: $o"
done
grep -q '(tzdata [0-9][0-9a-z]*)' "$t/z.c" || fail "the tzdata version is not named in the header"
if grep -q 'Los_Angeles' "$t/z.c"; then fail "a zone that was not asked for is in the file"; fi
gen '  Asia/Seoul   ' | grep -q 'tz_zone_count = 1;' || fail "blanks around a name"

for bad in 'Europe/Oslo Nowhere/Atlantis' 'Europe/Oslo europe/oslo' 'Asia/Seoul Asia/Seoul' '' '   '; do
  rc=0
  gen "$bad" > "$t/out" 2> "$t/err" || rc=$?
  [ "$rc" = 1 ] || fail "[$bad]: status $rc, not 1"
  [ ! -s "$t/out" ] || fail "[$bad]: a refusal wrote output"
  [ -s "$t/err" ] || fail "[$bad]: a refusal said nothing"
done
{ gen 'Europe/Oslo Nowhere/Atlantis' 2>&1 >/dev/null || true; } | grep -q 'Nowhere/Atlantis' || fail "the unknown zone is not named"
{ gen 'Asia/Seoul Asia/Seoul' 2>&1 >/dev/null || true; } | grep -q 'Asia/Seoul is listed twice' || fail "the duplicate is not named"

# The file builds with lib/tz, and a handle is a position.
cat > "$t/main.c" <<'MAIN'
#include <stdio.h>
#include "tz/tz.h"
int main(void)
{
    printf("%d %d %d %d\n", tz_find("Europe/Oslo"), tz_find("America/New_York"), tz_find("Asia/Seoul"), tz_find("America/Los_Angeles"));
    return 0;
}
MAIN
$cc -std=c11 -Wall -Wextra -Werror -I"$root/lib" -o "$t/main" "$t/main.c" "$t/z.c" "$root/lib/tz/tz.c"
[ "$("$t/main")" = "0 1 2 -1" ] || fail "tz_find: [$("$t/main")], not [0 1 2 -1]"

# Every zone's parsed rule is the one tz_rule_parse reads out of its text, field by field.
cat > "$t/parsed.c" <<'PARSED'
#include <stdio.h>
#include <string.h>
#include "tz/tz.h"
static int same_date(const tz_date *a, const tz_date *b)
{
    return a->kind == b->kind && a->m == b->m && a->w == b->w && a->d == b->d && a->n == b->n && a->time_s == b->time_s;
}
int main(void)
{
    int bad = 0;
    for (int i = 0; i < tz_zone_count; i++) {
        const tz_zone *z = &tz_zones[i];
        tz_rule r;
        if (tz_rule_parse(z->rule, &r)) { printf("%s: rule does not parse\n", z->name); bad++; continue; }
        const tz_rule *p = z->parsed;
        if (!p) { printf("%s: parsed is NULL\n", z->name); bad++; continue; }
        if (strcmp(p->std, r.std) || strcmp(p->dst, r.dst) || p->std_off != r.std_off || p->dst_off != r.dst_off
            || p->has_dst != r.has_dst || !same_date(&p->start, &r.start) || !same_date(&p->end, &r.end)) {
            printf("%s: parsed differs from tz_rule_parse(\"%s\")\n", z->name, z->rule);
            bad++;
        }
    }
    printf("%d zones, %d bad\n", tz_zone_count, bad);
    return bad != 0;
}
PARSED
$cc -std=c11 -Wall -Wextra -Werror -I"$root/lib" -o "$t/parsed" "$t/parsed.c" "$t/z.c" "$root/lib/tz/tz.c"
"$t/parsed" > "$t/parsed.out" || fail "the generated table's parsed rules: $(cat "$t/parsed.out")"
gen 'Europe/Oslo Asia/Seoul Africa/Cairo America/New_York America/Sao_Paulo Etc/UTC Asia/Kolkata Pacific/Auckland Africa/Casablanca Europe/Dublin' > "$t/z2.c"
$cc -std=c11 -Wall -Wextra -Werror -I"$root/lib" -o "$t/parsed2" "$t/parsed.c" "$t/z2.c" "$root/lib/tz/tz.c"
"$t/parsed2" > "$t/parsed.out" || fail "the generated table of ten zones, parsed rules: $(cat "$t/parsed.out")"

# The table tools/tz_gen.py writes (lib/tz/tzhist.c's shape) carries the same parsed rules, each row its own.
python3 -B - "$root/tools" "$t/h.c" <<'HISTPY'
import sys
sys.path.insert(0, sys.argv[1])
import tz_gen
tsv = tz_gen.read_tsv(sys.argv[1] + "/../lib/tz/tzdb.tsv")
names = ["Europe/Oslo", "Asia/Seoul", "America/New_York", "Africa/Cairo", "Asia/Tokyo", "Europe/Paris"]
tz_gen.write_hist(sys.argv[2], "test", [(n, tsv[n], None) for n in sorted(names)])
HISTPY
$cc -std=c11 -Wall -Wextra -Werror -I"$root/lib" -o "$t/parsed3" "$t/parsed.c" "$t/h.c" "$root/lib/tz/tz.c"
"$t/parsed3" > "$t/parsed.out" || fail "the table tz_gen.py writes, parsed rules: $(cat "$t/parsed.out")"

# tz_gen.py's agreement check.
python3 "$root/tools/tz_gen.py" --self-test > "$t/self" || fail "tz_gen.py --self-test: $(cat "$t/self")"

# The libc differential refuses a disagreement, naming the zone and the instant.
zi=/usr/share/zoneinfo
[ -f "$zi/America/New_York" ] || fail "$zi has no America/New_York: install tzdata"
oracle() {
  # tz_find's index: every two-zone table here names Etc/UTC first and a zone that sorts before it second
  ord=0; [ "$2" = 2 ] && ord='1, 0'
  printf '#include "tz/tz.h"\n%s\nconst tz_zone tz_zones[] = {\n%s\n};\nconst int tz_zone_count = %s;\nconst uint16_t tz_zone_order[] = { %s };\n' "${3:-}" "$1" "$2" "$ord" > "$t/table.c"
  $cc -std=gnu11 -Wall -Wextra -Werror ${4:+"-DTZ_ORACLE_TEST_EXCLUDED=$4"} -I"$root/lib" -o "$t/oracle" "$root/tools/tz_libc_oracle.c" "$root/lib/tz/tz.c" "$t/table.c"
  rc=0
  "$t/oracle" "$zi" > "$t/oracle.out" 2>&1 || rc=$?
}
oracle '    { "Etc/UTC", "UTC0", 0, 0 }, { "Etc/GMT+5", "<-05>5", 0, 0 },' 2
[ "$rc" = 0 ] || { cat "$t/oracle.out" >&2; fail "the libc oracle refused zones that agree (status $rc)"; }
grep -q '^tz_libc_oracle: 2 zones, [0-9]* instants, 0 disagreements in 0 zones$' "$t/oracle.out" || fail "the libc oracle's tally: $(cat "$t/oracle.out")"
oracle '    { "Etc/UTC", "UTC0", 0, 0 }, { "America/New_York", "EST5EDT,M3.2.0,M11.1.0", 0, 0 },' 2
[ "$rc" = 1 ] || fail "New York without its history: status $rc, not 1"
grep -q '^tz_libc_oracle: America/New_York at -*[0-9]* ([0-9-]*T[0-9:]*Z): lib/tz ' "$t/oracle.out" || fail "the refusal does not name the zone and an instant: $(head -3 "$t/oracle.out")"
grep -q 'disagreements in 1 zones$' "$t/oracle.out" || fail "one zone disagrees: $(tail -1 "$t/oracle.out")"
oracle '    { "Etc/UTC", "GMT0", 0, 0 },' 1
if [ "$rc" != 1 ] || ! grep -q '^tz_libc_oracle: Etc/UTC at .*: lib/tz 0 0 GMT, libc 0 0 UTC$' "$t/oracle.out"; then fail "an abbreviation alone that differs is not refused (status $rc)"; fi
# a history whose one type is UTC with the DST flag set, until 2101
oracle '    { "Etc/UTC", "UTC0", &h, 0 },' 1 'static const int64_t at[] = { 4133980800LL };
static const uint8_t ix[] = { 0 };
static const tz_type ty[] = { { 0, 1, "UTC" } };
static const tz_hist h = { 1, 1, at, ix, ty };'
if [ "$rc" != 1 ] || ! grep -q '^tz_libc_oracle: Etc/UTC at .*: lib/tz 0 1 UTC, libc 0 0 UTC$' "$t/oracle.out"; then fail "a DST flag alone that differs is not refused (status $rc)"; fi
oracle '    { "Nowhere/Atlantis", "UTC0", 0, 0 },' 1
if [ "$rc" != 1 ] || ! grep -q 'Nowhere/Atlantis: cannot open' "$t/oracle.out"; then fail "a zone with no file is not refused (status $rc)"; fi

# The exclusion list is keyed by platform (uname's sysname): an entry of this platform excuses the disagreement it
# names, an entry of another platform excuses nothing, and a stale entry of this platform is an error, while a
# stale entry of another is not looked at.
me="$(uname -s)"
ny='    { "Etc/UTC", "UTC0", 0, 0 }, { "America/New_York", "EST5EDT,M3.2.0,M11.1.0", 0, 0 },'
entry() { printf '{ "%s", "%s", -2208988800LL, 4133980800LL, "a test entry" },' "$1" "$2"; }
oracle "$ny" 2 "" "$(entry "$me" America/New_York)"
if [ "$rc" != 0 ]; then
    cat "$t/oracle.out" >&2
    fail "an entry of this platform ($me) does not excuse New York without its history (status $rc)"
fi
oracle "$ny" 2 "" "$(entry NotThisOS America/New_York)"
if [ "$rc" != 1 ] || grep -q 'excuses nothing' "$t/oracle.out"; then fail "an entry of another platform excuses a disagreement or is called stale (status $rc)"; fi
oracle '    { "Etc/UTC", "UTC0", 0, 0 },' 1 "" "$(entry "$me" Etc/UTC)"
if [ "$rc" != 1 ] || ! grep -q "the exclusion of Etc/UTC on $me excuses nothing" "$t/oracle.out"; then fail "a stale entry of this platform is not an error (status $rc)"; fi
oracle '    { "Etc/UTC", "UTC0", 0, 0 },' 1 "" "$(entry NotThisOS Etc/UTC)"
if [ "$rc" != 0 ]; then fail "a stale entry of another platform is an error (status $rc)"; fi

# APP_TZ_HISTORY (cbase.mk), on a minimal product made here: its two refusals, and one real link that reads
# New York's local mean time out of the compiled-in history.
prod="$t/prod"
mkdir -p "$prod/src"
# $(CBASE) below is the Makefile's, not the shell's.
# shellcheck disable=SC2016
printf 'CBASE := %s\nCBASE_PROVIDERS := local\nAPP_SRC_ROOTS := src\nAPP_TEST_ROOTS :=\nAPP_TZ_HISTORY := 1\nAPP_PROGS := tzprobe=src/tzprobe.c\ninclude $(CBASE)/cbase.mk\n' "$root" > "$prod/Makefile"
cat > "$prod/src/app.c" <<'APP'
#include "cbase/app.h"
static const cb_app APP = { .name = "tzprobe", .storeless = true };
const cb_app *const cb_main_app = &APP;
APP
cat > "$prod/src/tzprobe.c" <<'PROBE'
#include <stdio.h>
#include "tz/tz.h"
int main(void)
{
    int z = tz_find("America/New_York"), off = 0;
    int64_t t = (int64_t)tz_days_from_civil(1883, 1, 1) * 86400;
    char abbr[TZ_ABBR_MAX] = "";
    if (z < 0 || tz_offset_s(z, t * 1000, &off) || tz_local(z, t * 1000, NULL, NULL, abbr, NULL)) return 2;
    printf("%d %s\n", off, abbr);
    return 0;
}
PROBE
rc=0
make -C "$prod" -n APP_TZ_ZONES=Europe/Oslo build/tzprobe > "$t/mk.out" 2>&1 || rc=$?
if [ "$rc" = 0 ] || ! grep -q 'APP_TZ_HISTORY links every zone' "$t/mk.out"; then
    fail "APP_TZ_HISTORY with APP_TZ_ZONES is not refused (status $rc): $(tail -2 "$t/mk.out")"
fi
rc=0
make -C "$prod" -n APP_TZ_HISTORY=yes build/tzprobe > "$t/mk.out" 2>&1 || rc=$?
if [ "$rc" = 0 ] || ! grep -q 'APP_TZ_HISTORY is 1 or empty, not yes' "$t/mk.out"; then
    fail "APP_TZ_HISTORY=yes is not refused (status $rc): $(tail -2 "$t/mk.out")"
fi
make -C "$prod" -j4 build/tzprobe > "$t/mk.out" 2>&1 || { tail -5 "$t/mk.out" >&2; fail "a product with APP_TZ_HISTORY := 1 does not link"; }
if [ "$("$prod/build/tzprobe")" != "-17762 LMT" ]; then fail "New York in 1883 under APP_TZ_HISTORY: [$("$prod/build/tzprobe")], not [-17762 LMT]"; fi
# The rule compiler is cbase.mk's target under APP_TZ_HISTORY too: a product that links tzhist.c builds it by name.
make -C "$prod" build/gen/tz_rulegen > "$t/mk.out" 2>&1 || { tail -5 "$t/mk.out" >&2; fail "build/gen/tz_rulegen is not a target under APP_TZ_HISTORY := 1"; }
if [ "$(echo UTC0 | "$prod/build/gen/tz_rulegen" 2>&1)" != "{ \"UTC\", \"\", 0, 0, 0, { '\\0', 0, 0, 0, 0, 0 }, { '\\0', 0, 0, 0, 0, 0 } }" ]; then
    fail "tz_rulegen under APP_TZ_HISTORY: UTC0 gives [$(echo UTC0 | "$prod/build/gen/tz_rulegen" 2>&1)]"
fi
echo "tz_zones_test: ok"
