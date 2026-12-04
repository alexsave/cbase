# example/mcp_todo/Makefile - a todo list an MCP client (Claude's custom connectors, the MCP SDKs) reaches at
# POST /mcp, signed in through the platform's OAuth authorization server (docs/OAUTH.md, cb_app.oauth_server).
# Local provider alone, so it builds and tests with no cloud account.
#
#   make -C example/mcp_todo           build/cbase
#   make -C example/mcp_todo smoke     build/cbase and the end-to-end test against it (test/smoke_mcp_todo.c)
#   make -C example/mcp_todo gates     the source gates over this product (no JSON, names, numbers,
#                                      randomness, time zones)
#   make -C example/mcp_todo serve     build/cbase, then `cbase serve` from example/mcp_todo/ (set CBASE_PUBLIC_URL,
#                                      CBASE_JWT_SECRET and CBASE_DEV=1, see README of the route in src/mcp_todo_app.c)
#
# MCP is the platform's (cb_app.mcp_tools, core/src/mcp/mcp.h): its JSON-RPC is in core/src/core_json.c, so this
# product has no JSON file and names none to the JSON gate. The todo table is SQL, so src/todo_store.c is the one
# file that names the database library, and name_allow.txt (the name gate's allowlist for a product) says so.
CBASE := ../..
CBASE_PROVIDERS := local
APP_SRC_ROOTS := src
APP_TEST_ROOTS := test
APP_SMOKES := smoke_mcp_todo
APP_NAME_ALLOW := name_allow.txt
include $(CBASE)/cbase.mk

GATE_UNITS := unit_json_gate unit_name_gate unit_num_gate unit_random_gate unit_time_gate
.PHONY: gates
gates: $(addprefix build/test/,$(GATE_UNITS))
	@for u in $(GATE_UNITS); do build/test/$$u || exit 1; done

# THE SIGN-IN IN A BROWSER (test/oauth_browser.mjs): headless Chrome signs up, allows, and must reach the client's
# loopback redirect_uri with the code, which only a browser that enforces the pages' Content-Security-Policy can
# show. It needs Node 22 or later and Google Chrome (CHROME names one); without them it says skip.
# OAUTH_BROWSER=1 makes a missing browser a failure.
# The prefix walk runs behind cbase's own prefix-stripping proxy (tools/prefix_proxy), built in cbase's tree.
.PHONY: oauth-browser
oauth-browser: build/cbase
	@$(MAKE) --no-print-directory -C $(CBASE) build/prefix_proxy
	@node test/oauth_browser.mjs build/cbase $(CBASE)/build/prefix_proxy; rc=$$?; \
	if [ $$rc = 2 ]; then \
	  if [ "$(OAUTH_BROWSER)" = 1 ]; then echo "FAIL  oauth browser: OAUTH_BROWSER=1 and no Node 22 or later or no Chrome"; exit 1; fi; \
	  echo "skip  oauth browser: it needs Node 22 or later and Google Chrome (CHROME names one)"; \
	elif [ $$rc != 0 ]; then exit 1; fi
