# client/hosts/cdom/oauth_login/Makefile - the browser client of the OAuth login and consent pages
# (login.c, docs/OAUTH.md section 4.2), built on cdom with cdom.mk's APP_WASM and APP_PAGE rules.
#
#   make page                   build/login.html: the two scripts the server puts on a page that offers a
#                               passkey (the string table, then the shim and the module bundled into it)
#   make CDOM=<checkout> page   against a cdom checkout (default ../../../build/cdom, the pin host.mk fetches)
#
# The server embeds that file as core/src/oauth/oauth_client.html (a build product kept in the tree, so the
# server's own build needs neither a wasm32 compiler nor cdom): `make -C client gen-oauth-client` writes it and
# `make -C client check-oauth-client` builds it again and compares (client/hosts/cdom/host.mk).
CBASE := ../../../..
CDOM  ?= ../../../build/cdom
include $(CDOM)/cdom.mk
include $(CBASE)/client/client.mk

APP_WASM     := build/login.wasm
APP_SRC      := login.c $(CBC_B64_SRC)
APP_MODULES  := credentials
APP_CFLAGS   := -Wall -Wextra -Werror -I$(CBC_CB)lib
APP_LDFLAGS  := -Wl,--strip-all
APP_PAGE     := build/login.html
APP_PAGE_SRC := page.html

.PHONY: page clean
page: $(APP_WASM) $(APP_PAGE)
clean:
	@find build -mindepth 1 -delete 2>/dev/null || true
