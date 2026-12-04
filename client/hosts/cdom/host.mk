# hosts/cdom/host.mk - the cdom adapter (README.md here), as client/Makefile takes it: every
# host directory's host.mk is included there, and adds its check to HOST_CHECKS (`make check-hosts`).
#
#   make check-host-cdom  the host suite on this adapter (test/unit_host_cdom.c), natively and under
#                         ASan + UBSan, then the adapter, the core and lib/b64 compiled for wasm32
#                         with cdom.mk's flags, the libc gate over them, and a module linked by
#                         cdom.mk's APP_WASM rule; against cdom at CDOM_PIN (fetched into build/cdom),
#                         or CDOM=<a cdom checkout>
#   make check-minimal-example  the minimal app (example/minimal: one Makefile with cbase.mk, cdom.mk,
#                         client.mk and adapter.mk) built against the same cdom and run as a person
#                         runs it (example/minimal/check.sh: make serve, the route over curl, the
#                         page and its linked module, and the page in Chrome through cdom's
#                         tools/cdp.mjs, e2e.mjs); in check-host-cdom too
#   make gen-oauth-client  builds oauth_login/ (the OAuth pages' browser client, login.c) against this cdom
#                         and writes core/src/oauth/oauth_client.html, the file the server embeds, and its
#                         inputs stamp (core/src/oauth/oauth_client.inputs)
#   make check-oauth-client  builds it again from scratch: the inputs stamp everywhere, the bytes on the pinned
#                         toolchain (tools/wasm_toolchain), a failure off the pin under CI, a skip line elsewhere
#                         (in check-host-cdom too)
#   make check-cdom-pin-doc   README.md here names CDOM_PIN (pin_doc_check.sh); in `make check` too
#   make check-cdom-adapter-mk  adapter.mk refuses to be read without cdom.mk, no file is in two
#                         of the lists an app adds, and every doc shows the four includes in one
#                         order (adapter_mk_check.sh); in `make check` too
#   make check-cdom-readme-quotes  every block README.md here marks as quoted is a run of lines of
#                         the file it names (quote_check.sh); in `make check` too
#   make check-oauth-client-inputs  core/src/oauth/oauth_client.html against its inputs stamp, and the rule's own
#                         test (oauth_client.sh, oauth_client_test.sh); no toolchain; in `make check` too
#   make check-cdom-readme-code  the blocks README.md here marks as compiled build, and its
#                         key=value reader reads (compile_check.sh); in `make check` too
#
# cdom (github.com/alexsave/cdom) is fetched by its commit into build/cdom, never reached beside this
# tree (tools/repo_gate_test.sh). A new pin is the one line below, moved when the adapter has passed
# against the newer cdom, and README.md's "The pin is" line with it (check-cdom-pin-doc holds the
# two equal). The pin is a cdom with cdom.mk at its root (its sources and flags, which this build
# and adapter.mk take from it) and whose I/O contract (src/cdom.h, its rule at the top) holds
# cd_page_origin, cd_random_bytes and CD_WS_REFUSED.
CDOM_REPO := https://github.com/alexsave/cdom.git
CDOM_PIN  := 2b08f41256f238c5722af4c67a4630d2c802c8a1
CDOM      ?= build/cdom
CDOM_GOT  := $(if $(filter build/cdom,$(CDOM)),build/cdom/.pin-$(CDOM_PIN))
build/cdom/.pin-$(CDOM_PIN):
	rm -rf build/cdom && git init -q build/cdom
	git -C build/cdom fetch -q --depth 1 $(CDOM_REPO) $(CDOM_PIN)
	git -C build/cdom -c advice.detachedHead=false checkout -q --force FETCH_HEAD
	@test "$$(git -C build/cdom rev-parse HEAD)" = $(CDOM_PIN)
	@touch $@

# The pin as README.md here names it, which is what an app reads to pair cdom with this cbase:
# pin_doc_check.sh holds the README's commit to CDOM_PIN. And adapter.mk's two rules, read by make
# itself (adapter_mk_check.sh). Plain text, nothing fetched, so the client's own `make check` runs both.
.PHONY: test-host-cdom host-cdom-wasm check-host-cdom check-cdom-pin-doc check-cdom-adapter-mk check-cdom-readme-quotes \
        check-cdom-readme-code check-minimal-example
check-cdom-pin-doc:
	@bash hosts/cdom/pin_doc_check.sh hosts/cdom/README.md $(CDOM_PIN)
check-cdom-adapter-mk:
	@bash hosts/cdom/adapter_mk_check.sh '$(MAKE)'
check-cdom-readme-quotes:
	@bash hosts/cdom/quote_check.sh hosts/cdom/README.md ..
check-cdom-readme-code:
	@bash hosts/cdom/compile_check.sh hosts/cdom/README.md .. '$(CC)'
# The OAuth pages' client against its inputs stamp (hosts/cdom/oauth_client.sh, the rule's one owner): no
# toolchain, nothing fetched.
.PHONY: check-oauth-client-inputs
check-oauth-client-inputs:
	@bash hosts/cdom/oauth_client.sh inputs ..
	@bash hosts/cdom/oauth_client_test.sh ..
check: check-cdom-pin-doc check-cdom-adapter-mk check-cdom-readme-quotes check-cdom-readme-code check-oauth-client-inputs

# The rest reads cdom.mk, so it is read only once cdom is here: at the pin (its stamp) when fetched,
# or a CDOM checkout that has cdom.mk. Before that, each of its goals fetches cdom and runs make
# again on itself, which then reads this file's second half; nothing else (`make check`) fetches.
HOST_CDOM_GOALS := test-host-cdom host-cdom-wasm check-host-cdom check-minimal-example gen-oauth-client check-oauth-client \
                   build/test/unit_host_cdom build/asan/test/unit_host_cdom build/wasm/host_cdom_link.wasm
ifeq ($(wildcard $(if $(CDOM_GOT),$(CDOM_GOT),$(CDOM)/cdom.mk)),)
$(HOST_CDOM_GOALS): $(CDOM_GOT)
	@test -f $(CDOM)/cdom.mk || { echo "host.mk: CDOM=$(CDOM) has no cdom.mk: a cdom at the pin (README.md here) or later" >&2; exit 1; }
	@$(MAKE) --no-print-directory $@
else

# The adapter's sources and flags are adapter.mk's, the fragment a cdom app includes, and cdom's are
# cdom.mk's, so this build and an app's read one list: included once each, as adapter.mk's header
# says an app with cdom.mk's APP_WASM rule does (client.mk is client/Makefile's).
include $(CDOM)/cdom.mk
include hosts/cdom/adapter.mk

# NATIVELY, against test/unit_host_cdom.c's fakes of cdom's calls: the test's own flags, not
# CDOM_CFLAGS, which are a wasm32 module's (--target=wasm32 -nostdlib -mbulk-memory and cdom's own
# string.h, -isystem <cdom>/src/libc): a native test is built and linked with the host's compiler
# and C library. Of cdom.mk it takes only cdom's header path (its -I), for cdom.h's declarations.
# The core is linked as client/Makefile's own tests link it (SRC: with OIDC and lib/b64).
HOST_CDOM_SRC  := $(CBC_CDOM_SRC)
HOST_CDOM_INC  := $(CBC_CDOM_CFLAGS) $(filter -I%,$(CDOM_CFLAGS))
HOST_CDOM_TEST := $(HOST_CDOM_SRC) $(CBC_SUITE_SRC) test/unit_host_cdom.c
# cdom.h is C23; c2x is its spelling for gcc 13 and clang 17 too, as cdom.mk's HOST_STD.
HOST_CDOM_TEST_FLAGS = $(CFLAGS) -std=gnu2x $(CBC_SUITE_INC) $(HOST_CDOM_INC)
ASAN_CDOM_TEST_FLAGS = $(ASAN_CFLAGS) -std=gnu2x $(CBC_SUITE_INC) $(HOST_CDOM_INC)
$(eval $(call C_VARIANT,build/obj/host-cdom,CC,HOST_CDOM_TEST_FLAGS))
$(eval $(call C_VARIANT,build/obj/asan-cdom,CC,ASAN_CDOM_TEST_FLAGS))
$(call c_objs,build/obj/host-cdom,$(HOST_CDOM_TEST)) $(call c_objs,build/obj/asan-cdom,$(HOST_CDOM_TEST)): | $(CDOM_GOT)
build/test/unit_host_cdom: $(call c_objs,build/obj/host,$(SRC)) $(call c_objs,build/obj/host-cdom,$(HOST_CDOM_TEST))
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $^ -o $@
build/asan/test/unit_host_cdom: $(call c_objs,build/obj/asan,$(SRC)) $(call c_objs,build/obj/asan-cdom,$(HOST_CDOM_TEST))
	@mkdir -p $(@D)
	$(CC) $(ASAN_CFLAGS) $^ -o $@

# FOR wasm32, as a cdom app compiles it: the adapter, the shared host, the core and lib/b64 with
# cdom.mk's flags (CDOM_OPT, CDOM_CFLAGS: wasm32 on cdom's own string.h) and cbase's own on top
# (freestanding, as every cbase wasm32 object; the warnings; CBC_INC and CBC_CDOM_CFLAGS; the C standard is
# CDOM_CFLAGS' own, C23, which cdom.h is written in),
# objects the libc gate reads.
HOST_CDOM_WASM_OWN    := -ffreestanding -mno-nontrapping-fptoint $(WARN) $(INC) $(CBC_CDOM_CFLAGS)
HOST_CDOM_WASM_CFLAGS := $(CDOM_OPT) $(CDOM_CFLAGS) $(HOST_CDOM_WASM_OWN)
$(eval $(call C_VARIANT,build/obj/wasm-cdom,WASM_CC,HOST_CDOM_WASM_CFLAGS))
HOST_CDOM_WASM_OBJS := $(call c_objs,build/obj/wasm-cdom,$(CBC_SRC) $(CBC_B64_SRC) $(CBC_CDOM_SRC))
$(HOST_CDOM_WASM_OBJS): | $(CDOM_GOT)

# And linked into a module by cdom.mk's own APP_WASM rule, as an app is: link_app.c (a cd_main) and
# those objects, with cdom's core and the modules adapter.mk names (CBC_CDOM_MODULES): the adapter
# needs of the program nothing but cdom. The rule reads APP_* when make builds, so they are set here,
# after the one include of cdom.mk above.
APP_WASM    := build/wasm/host_cdom_link.wasm
APP_SRC     := hosts/cdom/link_app.c $(HOST_CDOM_WASM_OBJS)
APP_MODULES := $(CBC_CDOM_MODULES)
APP_CFLAGS  := $(HOST_CDOM_WASM_OWN)

test-host-cdom: build/test/unit_host_cdom build/asan/test/unit_host_cdom
	./build/test/unit_host_cdom
	./build/asan/test/unit_host_cdom
host-cdom-wasm: wasm-cc-check $(HOST_CDOM_WASM_OBJS) build/wasm/host_cdom_link.wasm
	@bash $(CB)tools/libc_gate.sh --nm $(WASM_NM) --cc '$(WASM_CC) --target=wasm32 -nostdlib -ffreestanding' $(HOST_CDOM_WASM_OBJS)
	@echo "host-cdom-wasm: $(words $(HOST_CDOM_WASM_OBJS)) objects for wasm32 with $(CDOM)/cdom.mk's flags, libc gate passed, linked by its APP_WASM rule"
# THE MINIMAL APP (example/minimal), against this cdom: its own make, as a product's, with the
# compiler this build took for wasm32.
.PHONY: check-minimal-example
check-minimal-example: wasm-cc-check
	WASM_CC='$(WASM_CC)' bash ../example/minimal/check.sh '$(MAKE)' '$(abspath $(CDOM))'
# THE OAUTH PAGES' BROWSER CLIENT (oauth_login/): a build product the server embeds, kept in the tree
# (core/src/oauth/oauth_client.html) so the server's own build needs neither a wasm32 compiler nor this cdom.
# Its bytes depend on the toolchain's exact release, so hosts/cdom/oauth_client.sh owns what is checked: gen
# writes the file and its inputs stamp (core/src/oauth/oauth_client.inputs); check-oauth-client builds it again
# from scratch, holds it to the stamp everywhere, and to the built bytes on the pinned toolchain
# (tools/wasm_toolchain): another toolchain fails under CI and says it skipped the byte check elsewhere. The
# policy of the pages that carry it hashes its text, so it is never edited by hand.
OAUTH_LOGIN       := hosts/cdom/oauth_login
OAUTH_CLIENT_HTML := ../core/src/oauth/oauth_client.html
# The build runs in a clean environment (env -i: PATH, HOME and TMPDIR alone), so the variables on this line are
# all that reach it from outside: a CDOM_OPT or any other of cdom.mk's ?= defaults set in the environment, and
# the parent make's command-line variables (MAKEFLAGS), are not. This line is a line of the inputs stamp.
# clean and page are two runs: one run under -j would build the page while clean deletes its build/.
OAUTH_LOGIN_MAKE   = env -i PATH="$$PATH" HOME="$$HOME" TMPDIR="$${TMPDIR:-/tmp}" $(MAKE) --no-print-directory -C $(OAUTH_LOGIN) CDOM='$(abspath $(CDOM))' WASM_CC='$(WASM_CC)'
.PHONY: gen-oauth-client check-oauth-client check-oauth-client-env oauth-client-cdom-opt
gen-oauth-client: wasm-cc-check
	$(OAUTH_LOGIN_MAKE) clean
	$(OAUTH_LOGIN_MAKE) page
	cp $(OAUTH_LOGIN)/build/login.html $(OAUTH_CLIENT_HTML)
	@bash hosts/cdom/oauth_client.sh stamp .. '$(WASM_CC)'
check-oauth-client: wasm-cc-check
	$(OAUTH_LOGIN_MAKE) clean
	$(OAUTH_LOGIN_MAKE) page
	@bash hosts/cdom/oauth_client.sh bytes .. '$(WASM_CC)' $(OAUTH_LOGIN)/build/login.html
	@bash hosts/cdom/oauth_client.sh makefiles .. '$(abspath $(CDOM))' \
	    $$($(OAUTH_LOGIN_MAKE) -pn page 2> /dev/null | sed -n 's/^MAKEFILE_LIST := //p')
# The clean environment held: CDOM_OPT=-O2 in the environment and on the command line of the make that runs
# the build, and the build still reads cdom's own default.
check-oauth-client-env: wasm-cc-check
	@v="$$(CDOM_OPT=-O2 $(MAKE) --no-print-directory oauth-client-cdom-opt CDOM_OPT=-O2)"; \
	w="$$(sed -n 's/^CDOM_OPT *?= *//p' '$(abspath $(CDOM))/cdom.mk')"; \
	if [ -z "$$w" ] || [ "$$v" != "$$w" ]; then \
	    echo "oauth-client: the build read CDOM_OPT '$$v' from outside, not cdom.mk's own '$$w'" >&2; exit 1; fi; \
	echo "oauth-client: the build reads cdom.mk's own CDOM_OPT ($$v) with -O2 in the environment and on the command line"
oauth-client-cdom-opt:
	@$(OAUTH_LOGIN_MAKE) -pn page 2> /dev/null | sed -n 's/^CDOM_OPT *:*= *//p' | head -1
check-host-cdom: check-cdom-pin-doc check-cdom-adapter-mk check-cdom-readme-quotes check-cdom-readme-code test-host-cdom host-cdom-wasm check-minimal-example check-oauth-client check-oauth-client-env
endif
HOST_CHECKS += check-host-cdom
