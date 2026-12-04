# cbase: a backend platform as one C process (DESIGN.md), built here with its example app.
#
# This Makefile is cbase.mk (the fragment every product includes; its header says what a product
# sets) with the example app (example/) as the product and every provider linked, so every
# platform test runs against a real app. A product builds the same way from its own Makefile.
#
#   make            build/cbase (`cbase serve`), build/bootstrap (the Lambda runtime, native, for
#                   the fake-runtime smoke)
#   make bootstrap  dist/bootstrap.zip: the static Linux arm64 Lambda binary
#   make test       every unit test (<side>/test/unit_*.c), each its own program, and
#                   compiler-gate (each <side>/test/gate/*.c, an include across the line, refused)
#   make smoke      the end-to-end smokes against a real build/cbase and build/bootstrap
#   make check      test + smoke + the client, the repository's own gates
#                   (tools/repo_gate_test.sh), the symbol gate over the local-only example's
#                   binary (tools/symbol_gate.sh), then the example as a local-only product in a
#                   fresh tree without providers/aws/ or ops/: built with the network denied,
#                   then its own check (tools/offline_build_test.sh --check: example/Makefile's
#                   tests, smokes and link check), and the platform's smokes against a storeless
#                   product (example/storeless), `make -C example serve` as a person runs it
#                   (tools/serve_test.sh), and `make new`'s server built, served and asked
#                   (tools/new_test.sh)
#   make check-asan the same tests, every object rebuilt under ASan + UBSan, and every fuzz
#                   corpus replayed through its target under them (make fuzz-replay)
#   make check-dynamo  the store conformance suite and the example smoke against DynamoDB Local
#                   (providers/aws/ops/dynamo_local.sh; needs Docker or a DynamoDB Local on 8000)
#   make fuzz, fuzz-smoke, fuzz-nightly, fuzz-replay, fuzz-merge, fuzz-seeds
#                   the libFuzzer targets (<side>/fuzz/fz_*.c; fuzz/fuzz.mk says what each does)
#   make coverage   the coverage build and gate (docs/COVERAGE.md)
#   make ops-test   the deploy tooling's tests (no AWS)
#   make cbase-tool-test   the deploy tool (tools/cbase, a launcher for the Python program in tools/cbase_cli)
#                   end to end through the real AWS CLI against a local fake of AWS
#                   (tools/cbase.d/test/cbase_test.sh; no AWS): part of check
#   make cbase-vm-test     the same for its VM side: group-init, the VM deploy, undeploy, group-destroy
#                   (tools/cbase.d/test/cbase_vm_test.sh; no AWS): part of check
#   make cbase-group-test  the same for the group commands (tools/cbase.d/test/cbase_group_test.sh): part of check
#   make cbase-render-test the VM renders against their golden files (tools/cbase_cli/test/vm_render_test.sh):
#                   part of check
#   make cbase-py-check    the Python's own checks and the launcher's (tools/cbase_cli/test/py_check.sh,
#                   launcher_test.sh): part of check
#   make serve      build/cbase, then run it as `cbase serve` from here (cbase.mk's APP_SERVE_DIR,
#                   APP_ENV_FILE, APP_SERVE_LISTEN; tools/serve.sh): 127.0.0.1:8642, or PORT
#   make serve-binary, make bootstrap   the static Linux arm64 binaries (ops/build_static.sh, Docker)
#   make new DIR=<path>   a new server on cbase in <path> (tools/new.sh): a Makefile, src/server.c
#                   answering GET / with "cbase" and /health, and a .gitignore; then `make serve`
#                   there. GIT=1 also makes it a git repository with cbase as its submodule
#   make clean
#
# Builds on macOS (clang, Homebrew openssl@3 and sqlite) and on Ubuntu 24.04 (gcc, libssl-dev,
# libsqlite3-dev). Nothing else is needed, and nothing is fetched.
CBASE := .
CBASE_PROVIDERS ?= local aws
EXAMPLE := example/
include example/app.mk
APP_DYNAMO_RUNS := 'build/test/smoke_example build/cbase'
APP_DYNAMO_DEPS := build/cbase build/test/smoke_example
include cbase.mk

# THE STARTER (tools/new.sh): `make -C <cbase> new DIR=<path>`. DIR is from where make was run
# (make's PWD, which make -C does not change), or absolute. tools/new_test.sh holds it (check).
.PHONY: new new-test
new:
	@sh tools/new.sh '$(DIR)' '$(GIT)' '$(or $(PWD),$(CURDIR))'
new-test:
	CHECK_JOBS=$(CHECK_JOBS) bash tools/new_test.sh
check: new-test

# The example as a consumer builds it (local alone), its tests and its link check, here in this
# tree; the client was checked once above. check runs the same in a tree without providers/aws/
# or ops/ instead (offline-build, below).
.PHONY: example-check example-serve repo-gate
example-check:
	$(MAKE) -C example check CBASE_CLIENT_CHECK=0
example-serve:
	$(MAKE) -C example build/$(APP_SERVE)
# THE TIME ZONE DATA (lib/tz): `make tz-update TZDATA=<a compiled main-format tzdata release's zoneinfo directory>` runs
# tools/tz_gen.py, which rewrites lib/tz/tzdb.tsv (every zone's POSIX rule, from the TZif footers), lib/tz/tzhist.c
# (every zone with its history, for APP_TZ_HISTORY) and the test oracle lib/tz/test/transitions.tsv (from Python's
# zoneinfo), and stops on a zone the footer cannot say. TZDATA must be main-format tzdata (an IANA release through
# zic, or the PyPI tzdata wheel's zoneinfo); rearguard data, which macOS ships in /usr/share/zoneinfo, is refused.
# Then `make lib-tests` runs the oracle tests. Python and the tzdata files are this target's alone; no build needs them.
.PHONY: tz-update ics-oracle
tz-update:
	@test -n "$(TZDATA)" || { echo "make tz-update TZDATA=<a compiled tzdata release's zoneinfo directory>" >&2; exit 2; }
	python3 tools/tz_gen.py --zoneinfo "$(TZDATA)"
# THE ZONE BENCH (lib/tz/tz_bench.c): tz_find over every name and tz_local over a year of hourly instants in three
# zones, against the full table, the median of 9 runs each. Not part of check: a timing, not a test.
.PHONY: bench-tz
bench-tz: build/tz_bench
	./build/tz_bench
build/tz_bench: lib/tz/tz_bench.c lib/tz/tz.c lib/tz/tzhist.c lib/tz/tz.h
	@mkdir -p $(@D)
	$(CC) -std=gnu11 -O2 -Wall -Wextra -Werror -Ilib -o $@ lib/tz/tz_bench.c lib/tz/tz.c lib/tz/tzhist.c
# The calendar writer's goldens read back by Python's icalendar (lib/ics/test/ics_oracle.py): a weekly event
# keeps its local time across DST when the library expands it. Needs `pip install icalendar tzdata`; not part of check.
PYTHON ?= python3
ics-oracle: build/ics_test
	$(PYTHON) -I lib/ics/test/ics_oracle.py lib/ics/test/golden
# Every test run of RUN_ALL is tools/run_one.sh's, in a TMPDIR of its own removed when the run ends; the test
# crashes a run on purpose (unit_tempdir --abort, a SIGKILL) and finds nothing left (tools/run_one_test.sh).
.PHONY: run-one-test
run-one-test: build/test/unit_tempdir
	bash tools/run_one_test.sh build/test/unit_tempdir
check: run-one-test
# The repository's own rules over its files (tools/repo_gate_test.sh): nothing reaches outside it.
repo-gate:
	bash tools/repo_gate_test.sh
# THE SYMBOL GATE (tools/symbol_gate.sh): the local-only example's build/cbase holds no global
# symbol any object under providers/aws defines (every one this build compiles: the provider's
# sources and its tests), nor one on the gate's word list. The aws objects are this build's, so
# the banned set grows with the provider and nobody keeps it.
AWS_GATE_OBJS := $(call c_objs,build/obj/cbase,$(sort $(wildcard providers/aws/src/*.c providers/aws/src/*/*.c providers/aws/test/*.c)))
.PHONY: symbol-gate offline-build
symbol-gate: example-serve $(AWS_GATE_OBJS)
	bash tools/symbol_gate.sh example/build/$(APP_SERVE) $(AWS_GATE_OBJS)
# THE OFFLINE BUILD (tools/offline_build_test.sh): the local-only example in a fresh copy of this
# repository's tracked tree with providers/aws/ and ops/ removed, built with the network denied
# and no fetcher on its PATH, then its own check there.
offline-build:
	CHECK_JOBS=$(CHECK_JOBS) bash tools/offline_build_test.sh --check
check: repo-gate symbol-gate offline-build

# THE OAUTH PAGES' CLIENT against its inputs stamp (the client's check-oauth-client-inputs, declared by the host
# that builds it): no toolchain and nothing fetched, so every check holds core/src/oauth/oauth_client.html to
# the sources it was generated from.
.PHONY: oauth-client-inputs
oauth-client-inputs:
	@$(MAKE) --no-print-directory -C client check-oauth-client-inputs
check: oauth-client-inputs

# THE STORELESS SMOKE: the platform's smokes against a product that keeps no store
# (example/storeless), so smoke_boot's storeless branch runs here as its stored one does above.
.PHONY: storeless-smoke
storeless-smoke:
	$(MAKE) -C example/storeless smoke
check: storeless-smoke

# THE MCP TODO EXAMPLE (example/mcp_todo): a product that takes the OAuth server's sign-in and serves an MCP route. Its
# smoke boots the real `cbase serve` of that product and walks the whole trip an MCP client makes (discovery,
# registration, login and consent, tokens, refresh, revocation, the tools, a restart, the trusted proxy), and its
# gates run the source gates over its own files.
.PHONY: mcp-todo-smoke
mcp-todo-smoke:
	$(MAKE) -C example/mcp_todo smoke gates oauth-browser
check: mcp-todo-smoke

# THE SERVE TEST (tools/serve_test.sh): `make -C example serve` as a person runs it, each case a
# real make and server: the run directory, the env file (present, absent, bad, already named), the
# listen default and its override, and a SIGTERM to make's child reaching the server.
.PHONY: serve-test
serve-test: example-serve
	bash tools/serve_test.sh
check: serve-test

# THE HTTP/2 AND gRPC MODULE A LA CARTE (docs/H2.md): a consumer that takes net/h2*, hpack, grpc and
# tls and only what they need is linked from exactly those objects (build/h2_alacarte, so a module
# that reached a provider or the product would not link), and core/test/h2_alacarte/check.sh holds its
# symbols against every symbol the providers' and the product's objects define. Part of check.
H2_ALACARTE_SRC := $(addprefix core/src/net/,h2.c h2_session.c hpack.c grpc.c tls.c) \
                   $(addprefix core/src/util/,str.c err.c log.c clock.c) lib/b64/b64.c lib/hex/hex.c
H2_ALACARTE_FORBID := $(call c_objs,build/obj/cbase,$(filter providers/% $(addsuffix /%,$(APP_SRC_ROOTS)),$(LIB_SRC)))
H2_ALACARTE_LIBS := $(OPENSSL_LDFLAGS) -lssl -lcrypto -lpthread
# $(call H2_ALONE,<program>,<main source>): a program of the module's objects and its main alone.
define H2_ALONE
build/$(1): $$(call c_objs,build/obj/cbase,$(2) $$(H2_ALACARTE_SRC))
	@mkdir -p $$(@D)
	@echo "  LINK $$@"
	@$$(CC) $$^ -o $$@ $$(H2_ALACARTE_LIBS)
endef
$(eval $(call H2_ALONE,h2_alacarte,core/test/h2_alacarte/h2_alacarte.c))
.PHONY: h2-alacarte
h2-alacarte: build/h2_alacarte $(H2_ALACARTE_FORBID)
	core/test/h2_alacarte/check.sh build/h2_alacarte $(H2_ALACARTE_FORBID)
check: h2-alacarte

# THE HTTP/2 INTEROP CHECK (core/test/h2_interop): the same module, alone, calling Node's node:http2
# over cleartext and TLS. Opt in, never part of check: it needs node (NODE) and the openssl CLI.
NODE ?= node
$(eval $(call H2_ALONE,h2_interop,core/test/h2_interop/h2_interop.c))
.PHONY: h2-interop
h2-interop: build/h2_interop
	NODE='$(NODE)' core/test/h2_interop/run.sh build/h2_interop

# THE FAKE STRIPE'S TESTS (tools/fake_stripe/test, tools/fake_stripe/README.md): the fake (build/fake_stripe,
# from cbase.mk, served by cbase's own HTTP server) driven over loopback by three programs: every call it
# imitates and four clients at once, its signed webhooks held to a verifier that shares no code with it (an
# RFC 2104 HMAC over lib/sha256.c), and its limits (the server's head and body caps, a Content-Length or
# number that is not a plain one, a form that does not decode, a data file it cannot trust). Seconds, no
# network beyond loopback, no Stripe account; part of check. `make fake-stripe-asan` runs the same against
# the fake built from the sanitized objects (AddressSanitizer and UBSan; cbase.mk build/fake_stripe_asan).
FS_DIR := tools/fake_stripe/test
FS_OUT := build/fake_stripe_test
FS_TESTS := test_client test_webhook test_limits
FS_CFLAGS := -std=c11 -O1 -g -Wall -Wextra -Werror -pthread -Ilib
$(FS_OUT)/test_client $(FS_OUT)/test_limits: $(FS_OUT)/%: $(FS_DIR)/%.c $(FS_DIR)/harness.h lib/num_parse.h
	@mkdir -p $(@D)
	@echo "  CC   $@"
	@$(CC) $(FS_CFLAGS) -o $@ $<
$(FS_OUT)/test_webhook: $(FS_DIR)/test_webhook.c $(FS_DIR)/harness.h lib/num_parse.h lib/sha256.c lib/sha256.h
	@mkdir -p $(@D)
	@echo "  CC   $@"
	@$(CC) $(FS_CFLAGS) -o $@ $(FS_DIR)/test_webhook.c lib/sha256.c
.PHONY: fake-stripe-test fake-stripe-asan
fake-stripe-test: build/fake_stripe $(addprefix $(FS_OUT)/,$(FS_TESTS))
	@for t in $(FS_TESTS); do echo "== fake_stripe $$t"; $(FS_OUT)/$$t build/fake_stripe || exit 1; done
fake-stripe-asan: build/fake_stripe_asan $(addprefix $(FS_OUT)/,$(FS_TESTS))
	@for t in $(FS_TESTS); do echo "== fake_stripe (asan) $$t"; $(FS_OUT)/$$t build/fake_stripe_asan || exit 1; done
check: fake-stripe-test

# THE FAKE CLAUDE CONNECTOR'S TESTS (tools/fake_claude, tools/fake_claude/README.md): build/fake_claude plays a Claude
# custom connector's whole OAuth trip (discovery, registration, PKCE, the login and consent pages, tokens, the MCP
# calls, refresh rotation, revoke) over loopback, with nothing of cbase linked in: libc, lib/sha256.c and lib/b64.
# Three programs drive it: test_units (the strict JSON reader, the loopback-only URL rule, the HTTP client's framing),
# test_stub (a stub server that is right in one case and wrong in one thing in each of the others, so each step's
# refusal is held), and test_trip (the real example/mcp_todo server, at the root of an origin and behind a path prefix
# through tools/prefix_proxy's prefix-stripping proxy, with the wrong-password and consent-deny cases). Seconds, except the 10 s the
# refresh rotation waits out; the prefix case runs through tools/prefix_proxy (its README.md); no network beyond loopback, no npm; part of check. `make fake-claude-asan` is the same
# with the fake and the tests built under AddressSanitizer and UBSan.
FC_DIR := tools/fake_claude
PP_DIR := tools/prefix_proxy
FC_SRC := $(FC_DIR)/fake_claude.c $(FC_DIR)/fc_json.c $(FC_DIR)/fc_http.c lib/sha256.c lib/b64/b64.c
FC_HDRS := $(wildcard $(FC_DIR)/*.h $(FC_DIR)/test/harness.h) $(PP_DIR)/prefix_proxy.h lib/num_parse.h lib/rng.h lib/fnv.h lib/sha256.h lib/b64/b64.h
FC_CFLAGS := -std=c11 -O1 -g -Wall -Wextra -Werror -pthread -Ilib
FC_ASAN_FLAGS := -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer
FC_TESTS := test_units test_stub test_trip
FC_TEST_SRC_test_units := $(FC_DIR)/fc_http.c $(FC_DIR)/fc_json.c
FC_TEST_SRC_test_stub := $(FC_DIR)/fc_http.c lib/sha256.c lib/b64/b64.c
FC_TEST_SRC_test_trip := $(FC_DIR)/fc_http.c $(PP_DIR)/prefix_proxy.c
FC_SERVER := example/mcp_todo/build/cbase
# $(call FC_RULES,<suffix>,<extra flags>): build/fake_claude<suffix> and the three tests in build/fake_claude_test<suffix>.
define FC_RULES
build/fake_claude$(1): $$(FC_SRC) $$(FC_HDRS)
	@mkdir -p $$(@D)
	@echo "  CC   $$@"
	@$$(CC) $$(FC_CFLAGS) $(2) -o $$@ $$(FC_SRC)
build/fake_claude_test$(1)/%: $$(FC_DIR)/test/%.c $$(FC_HDRS) $$(FC_DIR)/fc_http.c $$(FC_DIR)/fc_json.c
	@mkdir -p $$(@D)
	@echo "  CC   $$@"
	@$$(CC) $$(FC_CFLAGS) $(2) -o $$@ $$< $$(FC_TEST_SRC_$$*)
endef
# Each test's own extra sources (lib/sha256.c, lib/b64/b64.c) are prerequisites too: a change there rebuilds the binary.
define FC_TEST_DEPS
build/fake_claude_test$(1)/$(2): $$(FC_TEST_SRC_$(2))
endef
$(eval $(call FC_RULES,,))
$(eval $(call FC_RULES,_asan,$(FC_ASAN_FLAGS)))
$(foreach t,$(FC_TESTS),$(eval $(call FC_TEST_DEPS,,$(t))))
$(foreach t,$(FC_TESTS),$(eval $(call FC_TEST_DEPS,_asan,$(t))))
# THE PREFIX PROXY (tools/prefix_proxy/README.md): what Caddy's handle_path of a prefix does in front of an app, for a test.
# `make build/prefix_proxy` builds the program (`prefix_proxy --upstream PORT --prefix /openloops [--port-file FILE]`) from
# a product's cbase submodule as `make -C cbase build/prefix_proxy` builds build/fake_claude; the library
# (prefix_proxy.h) is linked by test_trip and the example's smoke. Its own test (rule, headers, the program's
# --port-file and SIGTERM) is part of check; `make prefix-proxy-asan` runs it under AddressSanitizer and UBSan.
PP_SRC := $(PP_DIR)/prefix_proxy.c
PP_HDRS := $(PP_DIR)/prefix_proxy.h
build/prefix_proxy: $(PP_DIR)/main.c $(PP_SRC) $(PP_HDRS)
	@mkdir -p $(@D)
	@echo "  CC   $@"
	@$(CC) $(FC_CFLAGS) -o $@ $(PP_DIR)/main.c $(PP_SRC)
build/prefix_proxy_asan: $(PP_DIR)/main.c $(PP_SRC) $(PP_HDRS)
	@mkdir -p $(@D)
	@echo "  CC   $@"
	@$(CC) $(FC_CFLAGS) $(FC_ASAN_FLAGS) -o $@ $(PP_DIR)/main.c $(PP_SRC)
build/prefix_proxy_test: $(PP_DIR)/test/test_prefix_proxy.c $(PP_SRC) $(PP_HDRS)
	@mkdir -p $(@D)
	@echo "  CC   $@"
	@$(CC) $(FC_CFLAGS) -o $@ $(PP_DIR)/test/test_prefix_proxy.c $(PP_SRC)
build/prefix_proxy_test_asan: $(PP_DIR)/test/test_prefix_proxy.c $(PP_SRC) $(PP_HDRS)
	@mkdir -p $(@D)
	@echo "  CC   $@"
	@$(CC) $(FC_CFLAGS) $(FC_ASAN_FLAGS) -o $@ $(PP_DIR)/test/test_prefix_proxy.c $(PP_SRC)
.PHONY: prefix-proxy-test prefix-proxy-asan
prefix-proxy-test: build/prefix_proxy build/prefix_proxy_test
	@echo "== prefix_proxy"; build/prefix_proxy_test build/prefix_proxy
prefix-proxy-asan: build/prefix_proxy_asan build/prefix_proxy_test_asan
	@echo "== prefix_proxy (asan)"; build/prefix_proxy_test_asan build/prefix_proxy_asan
check: prefix-proxy-test
# The example server is built by its own Makefile, unchanged. Under check the example's smoke builds it too, so this waits
# for that one (two makes in one build directory would race).
.PHONY: fake-claude-server fake-claude-test fake-claude-asan
fake-claude-server:
	@$(MAKE) -C example/mcp_todo build/cbase
ifneq ($(filter check,$(MAKECMDGOALS)),)
fake-claude-server: | mcp-todo-smoke
endif
fake-claude-test: build/fake_claude fake-claude-server $(addprefix build/fake_claude_test/,$(FC_TESTS))
	@echo "== fake_claude test_units"; build/fake_claude_test/test_units
	@echo "== fake_claude test_stub"; build/fake_claude_test/test_stub build/fake_claude
	@echo "== fake_claude test_trip"; build/fake_claude_test/test_trip build/fake_claude $(FC_SERVER)
fake-claude-asan: build/fake_claude_asan fake-claude-server $(addprefix build/fake_claude_test_asan/,$(FC_TESTS))
	@echo "== fake_claude (asan) test_units"; build/fake_claude_test_asan/test_units
	@echo "== fake_claude (asan) test_stub"; build/fake_claude_test_asan/test_stub build/fake_claude_asan
	@echo "== fake_claude (asan) test_trip"; build/fake_claude_test_asan/test_trip build/fake_claude_asan $(FC_SERVER)
check: fake-claude-test

# THE DEPLOY TOOL (tools/cbase, README.md "./cbase deploy tool"): tools/cbase is a launcher for the Python
# program in tools/cbase_cli (its README.md). The oracles run it as an app does, through the real AWS CLI,
# against tools/cbase.d/test/fake_aws.c on loopback (built by each test itself); vm_render_test.sh holds the
# VM renders to their golden files, aws_resident_test.sh holds the resident AWS CLI (CBASE_TEST_AWS=resident) to the per-process one, and py_check.sh and launcher_test.sh check the Python and its launcher.
# All of them are part of check. cbase-cli-test is cbase_test.sh narrowed to CBASE_CLI_SECTIONS, for a
# quick run.
.PHONY: cbase-tool-test cbase-vm-test cbase-group-test cbase-render-test cbase-py-check cbase-cli-test cbase-aws-resident-test
cbase-tool-test:
	bash tools/cbase.d/test/cbase_test.sh
cbase-vm-test:
	bash tools/cbase.d/test/cbase_vm_test.sh
cbase-group-test:
	bash tools/cbase.d/test/cbase_group_test.sh
cbase-aws-resident-test:
	bash tools/cbase.d/test/aws_resident_test.sh
cbase-render-test:
	bash tools/cbase_cli/test/vm_render_test.sh
cbase-py-check:
	bash tools/cbase_cli/test/py_check.sh
	bash tools/cbase_cli/test/launcher_test.sh
# CBASE_TOOL_TESTS=0 leaves them out of check, for a CI job that runs them as their own job (the macOS
# runner, where the five together take about 25 minutes, mostly the AWS CLI's start per call).
CBASE_TOOL_TESTS ?= 1
ifneq ($(CBASE_TOOL_TESTS),0)
check: cbase-tool-test cbase-vm-test cbase-group-test cbase-aws-resident-test cbase-render-test cbase-py-check
endif
CBASE_CLI_SECTIONS ?= conf secrets dispatch
cbase-cli-test:
	CBASE_TEST_ONLY='$(CBASE_CLI_SECTIONS)' bash tools/cbase.d/test/cbase_test.sh

# The deploy tooling's own tests (ops/test, providers/*/ops/test): no AWS, no network, a stub `aws`
# and scratch git trees. CI's ops job runs them; they are not part of check.
OPS_TESTS := $(sort $(wildcard ops/test/*.sh providers/*/ops/test/*.sh)) tools/changed_files_test.sh tools/tz_zones_test.sh
.PHONY: ops-test
ops-test:
	@for t in $(OPS_TESTS); do echo "== $$t"; bash $$t || exit 1; done
