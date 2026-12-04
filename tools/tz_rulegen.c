/* tz_rulegen.c - POSIX TZ rule texts to C initializers of a tz_rule (lib/tz/tz.h), by lib/tz/tz.c's own parser.
 *
 *   tz_rulegen < rules.txt      one rule text per line in, one initializer per line out, every field in
 *                               struct order: { "EST", "EDT", -18000, -14400, 1, { 'M', 3, 2, 0, 0, 7200 }, ... }
 *
 * A line that is not a rule stops it: status 1, the line named on stderr. tools/tz_zones.awk (build/gen/tz_zones.c)
 * and tools/tz_gen.py (lib/tz/tzhist.c) write the results as the `parsed` field of their zone tables. */
#include <stdio.h>
#include <string.h>
#include "../lib/tz/tz.h"

/* lib/tz/tz.c links against a zone table; this tool has no zones. */
const tz_zone tz_zones[] = { { 0, 0, 0, 0 } };
const int tz_zone_count = 0;
const uint16_t tz_zone_order[] = { 0 };

static void str(const char *s)
{
    putchar('"');
    for (; *s; s++) {
        if (*s == '"' || *s == '\\') putchar('\\');
        putchar(*s);
    }
    putchar('"');
}

static void date(const tz_date *d)
{
    if (d->kind) printf("{ '%c', ", d->kind);
    else printf("{ '\\0', ");
    printf("%d, %d, %d, %d, %d }", d->m, d->w, d->d, d->n, (int)d->time_s);
}

int main(void)
{
    char line[4096];
    while (fgets(line, sizeof line, stdin)) {
        size_t n = strlen(line);
        if (n && line[n - 1] == '\n') line[--n] = 0;
        else if (n == sizeof line - 1) {
            fprintf(stderr, "tz_rulegen: a line longer than %zu bytes\n", sizeof line - 2);
            return 1;
        }
        tz_rule r;
        if (tz_rule_parse(line, &r)) {
            fprintf(stderr, "tz_rulegen: not a rule: \"%s\"\n", line);
            return 1;
        }
        printf("{ ");
        str(r.std);
        printf(", ");
        str(r.dst);
        printf(", %d, %d, %d, ", (int)r.std_off, (int)r.dst_off, r.has_dst);
        date(&r.start);
        printf(", ");
        date(&r.end);
        printf(" }\n");
    }
    return 0;
}
