# Which clang compiles a kernel for wasm32, and the guard that refuses the
# wrong one. Included by a product Makefile in its wasm section (NOT above its
# first target: this file defines the `wasm-cc-check` target, and the first
# target make reads is the default goal).
#
#   include $(CB)tools/wasm_cc.mk
#   wasm: wasm-cc-check
#
# THE COMPILER IS PART OF THE OUTPUT, so picking it up off PATH is picking up
# whatever is there. On a Mac that is Apple clang, and the old protection was
# that Apple clang could not target wasm32 at all, so the wrong one failed
# loudly. That protection expired: Apple clang 21 targets wasm32 fine and
# produces different bytes from the pinned toolchain, silently (measured on
# the first product to ship a module: 271 B larger; on every freestanding
# object of the newer kernels, every single .o differs). The build succeeds and
# the bytes are wrong, which is why this is a guard and not advice.
#
# So macOS defaults to the pinned Homebrew LLVM when it is installed, and
# wasm-cc-check refuses Apple clang outright. Setting WASM_CC= explicitly still
# wins (CI's tools/ci_llvm.sh exports it), and still meets the guard.
ifeq ($(origin WASM_CC),undefined)
  ifneq ($(wildcard /opt/homebrew/opt/llvm/bin/clang),)
    WASM_CC := /opt/homebrew/opt/llvm/bin/clang
  else
    WASM_CC := clang
  endif
endif

# The pinned release: tools/wasm_toolchain, its one home, which tools/ci_llvm.sh installs exactly. A warning
# and not a refusal here: a different point release can be kilobytes (the OAuth pages' client: 35018 B on
# 23.1.5 and 23.1.6, 37878 B on 23.1.7), and a check that holds bytes to the pin (the client's
# check-oauth-client) says so itself.
WASM_LLVM_VERSION := $(strip $(shell cat '$(dir $(lastword $(MAKEFILE_LIST)))wasm_toolchain'))

.PHONY: wasm-cc-check
wasm-cc-check:
	@v="$$($(WASM_CC) --version 2>/dev/null | head -1)"; \
	case "$$v" in \
	  "") echo "wasm: WASM_CC=$(WASM_CC) is not runnable" >&2; exit 1;; \
	  *"Apple clang"*) \
	    echo "wasm: WASM_CC=$(WASM_CC) is $$v" >&2; \
	    echo "wasm: Apple clang targets wasm32 but does NOT produce the pinned bytes" >&2; \
	    echo "wasm: install the pinned toolchain (brew install llvm binaryen) or pass WASM_CC=" >&2; \
	    exit 1;; \
	esac; \
	case "$$v" in \
	  *"clang version $(WASM_LLVM_VERSION) "*|*"clang version $(WASM_LLVM_VERSION)") ;; \
	  *) echo "wasm: WASM_CC is $$v, not the pinned clang $(WASM_LLVM_VERSION) (tools/wasm_toolchain) - bytes may differ from CI" >&2;; \
	esac

# THE SAME FILES FOR wasm32, freestanding, as a `wasm` target: the proof that a
# kernel reaches nothing past the few libc names its module supplies.
# Objects only, in their own variant (c_rules.mk, included first), so the proof
# recompiles what changed and not the kernel. $(WARN) is the product's one
# list of warnings. WASM_LIBC_INC is the directory of the product's own
# freestanding libc headers: a C library is the final program's, and cbase
# ships none (tools/libc_gate.sh; client/wasm is the client module's own).
#
#   WASM_LIBC_INC := wasm/include
#   $(eval $(call WASM_OBJECT_PROOF,$(SRC)))
WASM_OBJECT_FLAGS = --target=wasm32 -Oz -nostdlib -ffreestanding $(WARN) $(addprefix -isystem ,$(WASM_LIBC_INC))
define WASM_OBJECT_PROOF
$(call C_VARIANT,build/wasm,WASM_CC,WASM_OBJECT_FLAGS)
.PHONY: wasm
wasm: wasm-cc-check $$(call c_objs,build/wasm,$(1))
	@echo "wasm32 objects in build/wasm/"
endef
