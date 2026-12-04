# Mutation check: build/gen/tz_rulegen is a target under APP_TZ_HISTORY (TZ1f)

The mutant was applied to a clean tree, the test run, and the file restored from a copy, then slept 1.2 s and touched.

- cbase.mk back as it was (the tz_rulegen rule inside the APP_TZ_ZONES block): tools/tz_zones_test.sh red, status 1, "build/gen/tz_rulegen is not a target under APP_TZ_HISTORY := 1" (make: "No rule to make target `build/gen/tz_rulegen'").
