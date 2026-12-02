# example/mcp_todo/Makefile - a todo list an MCP client (Claude's custom connectors, the MCP SDKs) reaches at
# POST /mcp, signed in through the platform's OAuth authorization server (docs/OAUTH.md, cb_app.oauth_server).
# Local provider alone, so it builds and tests with no cloud account.
#
#   make -C example/mcp_todo           build/cbase
#   make -C example/mcp_todo smoke     build/cbase and the end-to-end test against it (test/smoke_mcp_todo.c)
#   make -C example/mcp_todo gates     the source gates over this product (the one JSON file, names, numbers,
#                                      randomness, time zones)
#   make -C example/mcp_todo serve     build/cbase, then `cbase serve` from example/mcp_todo/ (set CBASE_PUBLIC_URL,
#                                      CBASE_JWT_SECRET and CBASE_DEV=1, see README of the route in src/mcp_todo_app.c)
#
# MCP is a format of someone else's, JSON-RPC, so its JSON is in one file, src/mcp_json.c, which APP_JSON_FILES
# names to the JSON gate (DESIGN.md "Where JSON is tolerated", item 3). The todo table is SQL, so src/todo_store.c is
# the one file that names the database library, and name_allow.txt (the name gate's allowlist for a product) says so.
CBASE := ../..
CBASE_PROVIDERS := local
APP_SRC_ROOTS := src
APP_TEST_ROOTS := test
APP_SMOKES := smoke_mcp_todo
APP_JSON_FILES := src/mcp_json.c
APP_NAME_ALLOW := name_allow.txt
include $(CBASE)/cbase.mk

GATE_UNITS := unit_json_gate unit_name_gate unit_num_gate unit_random_gate unit_time_gate
.PHONY: gates
gates: $(addprefix build/test/,$(GATE_UNITS))
	@for u in $(GATE_UNITS); do build/test/$$u || exit 1; done
