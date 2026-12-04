# lib/'s own tests, built once here for every build that runs them (cbase.mk).
#
#   LIB_TESTS := b64_test hex_test     (optional: a product that links fewer of lib/ names its own list)
#   include $(CB)tools/c_rules.mk
#   include $(CB)tools/lib_tests.mk
#   $(call LIB_TESTS_IN,,build/obj/host,CC,CFLAGS)
#   $(call LIB_TESTS_IN,asan_,build/obj/asan,CC,ASAN_FLAGS)
#   check: lib-tests
#   check-asan: lib-tests-asan
#
# LIB_TESTS defaults to every test below (LIB_TEST_NAMES). A product that sets its own list sets it
# BEFORE the include: it is the prerequisite list of the two targets at the bottom of this file, and
# make reads a prerequisite list once, when it reads the rule.
#
# WHICH TESTS A BUILD RUNS IS THE BUILD'S (LIB_TESTS, and LIB_ASAN_TESTS when the sanitized list is
# shorter). WHAT EACH TEST IS BUILT FROM is this file's, because that is a fact about lib/.
# EVERY lib/ test is registered here: a lib/**/*_test.c missing from LIB_TEST_SRC_* is an error, so
# a new test cannot stay unbuilt and unrun.
#
# A test that needs a library beyond -lm (sha256_openssl_test: libcrypto) takes it from
# LIB_TEST_LIBS_<name>, empty unless the including makefile sets it before the include.
#
#   $(1)  the prefix on the program's name: build/$(1)<test>
#   $(2)  the variant the objects are compiled in (c_rules.mk)
#   $(3)  the NAME of the compiler variable, for the link
#   $(4)  the NAME of the flags variable, for the link
#
# The names are lib-tests and LIB_TEST_*, not shared-tests: a product that keeps shared helpers of
# its own, with a shared_tests.mk of its own, includes both without a clash. -lm on every link:
# some need it and it costs the rest nothing.

LIB_DIR ?= $(CB)lib

LIB_TEST_SRC_le_bytes_test     := le_bytes_test.c
LIB_TEST_SRC_rng_test          := rng_test.c
LIB_TEST_SRC_fnv_test          := fnv_test.c
LIB_TEST_SRC_siphash_test      := siphash_test.c
LIB_TEST_SRC_clock_test        := clock_test.c
LIB_TEST_SRC_percentile_test   := stats/percentile_test.c
LIB_TEST_SRC_sha256_test       := sha256_test.c sha256.c
LIB_TEST_SRC_sha256_openssl_test := sha256_openssl_test.c sha256.c
LIB_TEST_SRC_b64_test          := b64/b64.c b64/b64_test.c
LIB_TEST_SRC_hex_test          := hex/hex.c hex/hex_test.c
LIB_TEST_SRC_cbor_test         := cbor/cbor.c cbor/cbor_test.c
LIB_TEST_SRC_hist_test         := stats/hist.c stats/hist_test.c
LIB_TEST_SRC_proc_test         := proc.c proc_test.c
LIB_TEST_SRC_stream_frame_test := stream_frame_test.c
LIB_TEST_SRC_tz_test           := tz/tz.c tz/tz_test.c
LIB_TEST_SRC_tz_hist_test      := tz/tz.c tz/tzhist.c tz/tz_hist_test.c
LIB_TEST_SRC_tz_fast_test      := tz/tzhist.c tz/tz_fast_test.c   # includes tz/tz.c itself: it reaches the static in_dst
LIB_TEST_SRC_ics_test          := tz/tz.c ics/ics.c ics/gcal.c ics/ics_test.c
LIB_TEST_SRC_num_parse_test    := num_parse_test.c

LIB_TEST_NAMES := le_bytes_test rng_test fnv_test siphash_test clock_test percentile_test sha256_test sha256_openssl_test \
                  b64_test hex_test cbor_test hist_test proc_test stream_frame_test tz_test tz_hist_test tz_fast_test ics_test num_parse_test
LIB_TESTS ?= $(LIB_TEST_NAMES)

# THE DRIFT GATE: every test file under LIB_DIR is some registered test's source.
LIB_TEST_REGISTERED := $(sort $(foreach t,$(LIB_TEST_NAMES),$(addprefix $(LIB_DIR)/,$(filter %_test.c,$(LIB_TEST_SRC_$(t))))))
LIB_TEST_UNREGISTERED := $(filter-out $(LIB_TEST_REGISTERED),$(wildcard $(LIB_DIR)/*_test.c $(LIB_DIR)/*/*_test.c))
ifneq ($(strip $(LIB_TEST_UNREGISTERED)),)
  $(error tools/lib_tests.mk: lib test not registered in LIB_TEST_NAMES/LIB_TEST_SRC_*: $(LIB_TEST_UNREGISTERED))
endif

define LIB_TEST_RULE
build/$(1)$(5): $$(call c_objs,$(2),$$(addprefix $$(LIB_DIR)/,$$(LIB_TEST_SRC_$(5))))
	@mkdir -p $$(@D)
	$$($(3)) $$($(4)) $$^ $$(LIB_TEST_LIBS_$(5)) -lm -o $$@
endef

LIB_TESTS_IN = $(foreach t,$(LIB_TEST_NAMES),$(eval $(call LIB_TEST_RULE,$(1),$(2),$(3),$(4),$(t))))

# A build that runs fewer of them sanitized says which; otherwise all.
LIB_ASAN_TESTS ?= $(LIB_TESTS)

.PHONY: lib-tests lib-tests-asan
lib-tests: $(addprefix build/,$(LIB_TESTS))
	@for t in $(LIB_TESTS); do echo "./build/$$t"; ./build/$$t || exit 1; done

lib-tests-asan: $(addprefix build/asan_,$(LIB_ASAN_TESTS))
	@for t in $(LIB_ASAN_TESTS); do echo "./build/asan_$$t"; ./build/asan_$$t || exit 1; done
