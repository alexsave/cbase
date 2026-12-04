# Mutation checks: the zones' rules parsed at generation time (tz_zone.parsed)

Each mutant was applied alone to a clean tree, the relevant test was run, and the file was restored by rewriting it, sleeping 1.2 s and touching it.
tools/tz_zones_test.sh was run up to and including its parsed-rule checks, because its later libc differential refuses on this Mac for reasons older than this change (stale Darwin exclusions).

| Mutant | Test | Failing assertion |
| --- | --- | --- |
| (a) tools/tz_rulegen.c prints dst_off where std_off goes and the reverse | tools/tz_zones_test.sh | "the generated table's parsed rules: Europe/Oslo: parsed differs from tz_rule_parse(...)", 2 of 3 zones bad (Seoul has no DST, so its two offsets are equal) |
| (b) tools/tz_zones.awk gives row k the rule (k + 1) mod n | tools/tz_zones_test.sh | "Seoul's rule is not the tsv's" (the row's text-and-parsed-rule line no longer matches) |
| (c) tools/tz_gen.py write_hist points the Europe/Paris row at New York's tz_r | tools/tz_zones_test.sh | "the table tz_gen.py writes, parsed rules: Europe/Paris: parsed differs from tz_rule_parse(...)" |
| (c2) lib/tz/tzhist.c with the Europe/Paris row at &tz_r8 instead of &tz_r7 | lib/tz/tz_fast_test.c | tz_fast_test.c:516 [parsed rules] differ == 0, 1 differ (the random-instant checks fail as well) |
| (d) tools/tz_rulegen.c writes every date's time_s plus one | tools/tz_zones_test.sh | "the generated table's parsed rules: ... parsed differs from tz_rule_parse(...)", 3 of 3 zones bad |
| (e) lib/tz/tz.c zone_rule returns NULL for a NULL parsed instead of parsing the text | lib/tz/tz_test.c | tz_test.c:419 [hand table: no zone has a parsed rule, and the text is parsed per call] New York in July: offset 0 (273 assertions fail in all) |
| (e2) the same mutant | lib/tz/tz_fast_test.c | tz_fast_test.c:520 [parsed rules] a zone with no parsed rule is parsed from its text |

(b) fails at the row text check first, which runs before the parsed-rule check.
The two tz_gen.py-shaped and generated-table checks do not share a code path with the awk, so each mutant is caught by the table it concerns.
