# tz_zones.awk - build/gen/tz_zones.c: an app's time zones, from lib/tz/tzdb.tsv (cbase.mk).
#
#   awk -v zones='America/New_York Europe/Oslo' -f tools/tz_zones.awk lib/tz/tzdb.tsv > tz_zones.c
#
# tools/tz_zones.sh runs it twice. Without `inits` it prints the app's distinct rule texts, one per line, in first-seen
# order (k = 0, 1, ...); tools/tz_rulegen.c turns each into the initializer of a tz_rule, the one parser of what a rule
# means. With `inits` (the file of those initializers, line k for rule k) it writes the table: each distinct rule is
# `static const tz_rule tz_r<k>`, and each row ends with &tz_r<k>, its parsed rule (tz_zone.parsed, lib/tz/tz.h).
#
# `zones` is the app's APP_TZ_ZONES. The file holds exactly those zones, in that order, so a zone's index
# (tz_find's answer) is its position in the list, and the app links only its own rules. A name that is
# not in the tsv, or is listed twice, stops the build (exit 1, the reason on stderr).
# Beside the table goes tz_find's index, tz_zone_order (lib/tz/tz.h): the positions in ascending byte order of the
# names, as C's strcmp orders them. awk's own < on strings may follow the locale's collation, so the names are
# compared here byte by byte through ord[], whatever the locale.
BEGIN {
    FS = "\t"
    nk = 0
    for (i = 1; i < 256; i++) ord[sprintf("%c", i)] = i
}

# strcmp's sign for a and b: the first differing byte decides, a prefix sorts first.
function bytecmp(a, b,    n, i, x, y) {
    n = length(a) < length(b) ? length(a) : length(b)
    for (i = 1; i <= n; i++) {
        x = ord[substr(a, i, 1)]; y = ord[substr(b, i, 1)]
        if (x != y) return x < y ? -1 : 1
    }
    return length(a) < length(b) ? -1 : length(a) > length(b) ? 1 : 0
}
/^# tzdata / { version = $0; sub(/^# tzdata /, "", version); sub(/:.*/, "", version); next }
/^#/ || NF == 0 { next }
{ rule[$1] = $2 }
END {
    n = split(zones, want, /[ \t\n]+/)
    out = ""
    count = 0
    for (i = 1; i <= n; i++) {
        z = want[i]
        if (z == "") continue
        if (!(z in rule)) { printf "tz_zones: %s is not a zone of lib/tz/tzdb.tsv (tzdata %s)\n", z, version > "/dev/stderr"; bad = 1; continue }
        if (z in seen) { printf "tz_zones: %s is listed twice in APP_TZ_ZONES\n", z > "/dev/stderr"; bad = 1; continue }
        if (z ~ /["\\]/ || rule[z] ~ /["\\]/) { printf "tz_zones: %s: a quote or backslash cannot go in a C string\n", z > "/dev/stderr"; bad = 1; continue }
        seen[z] = 1
        if (!(rule[z] in kidx)) { kidx[rule[z]] = nk; krule[nk] = rule[z]; nk++ }
        out = out sprintf("    { \"%s\", \"%s\", 0, &tz_r%d },\n", z, rule[z], kidx[rule[z]])
        name[count] = z
        count++
    }
    if (!bad && count == 0) { print "tz_zones: no zone given (APP_TZ_ZONES is empty)" > "/dev/stderr"; bad = 1 }
    if (bad) exit 1
    if (count > 65535) { print "tz_zones: more than 65535 zones (tz_zone_order holds uint16_t positions)" > "/dev/stderr"; exit 1 }
    if (inits == "") {
        for (k = 0; k < nk; k++) print krule[k]
        exit 0
    }
    defs = ""
    for (k = 0; k < nk; k++) {
        if ((getline line < inits) <= 0) { printf "tz_zones: %s holds fewer initializers than the %d rules\n", inits, nk > "/dev/stderr"; exit 1 }
        defs = defs sprintf("static const tz_rule tz_r%d = %s;\n", k, line)
    }
    if ((getline line < inits) > 0) { printf "tz_zones: %s holds more initializers than the %d rules\n", inits, nk > "/dev/stderr"; exit 1 }
    # insertion sort of the positions: an app names a few zones
    for (i = 0; i < count; i++) {
        p = i
        for (j = i; j > 0 && bytecmp(name[pos[j - 1]], name[p]) > 0; j--) pos[j] = pos[j - 1]
        pos[j] = p
    }
    order = ""
    for (i = 0; i < count; i++) order = order (i ? ", " : "") pos[i]
    printf "// tz_zones.c - written by cbase.mk from lib/tz/tzdb.tsv (tzdata %s): this app's zones (APP_TZ_ZONES), in that order.\n", version
    printf "#include \"tz/tz.h\"\n"
    printf "%s", defs
    printf "const tz_zone tz_zones[] = {\n%s};\n", out
    printf "const int tz_zone_count = %d;\n", count
    printf "const uint16_t tz_zone_order[] = { %s };\n", order
}
