// mcp_todo_app.c - a todo list an MCP client reaches at POST /mcp (Model Context Protocol, Streamable HTTP, no
// streaming), signed in through the platform's OAuth authorization server.
//
// WHAT IT SHOWS. The platform does the OAuth (cb_app.oauth_server: discovery, registration, the login and consent
// pages, tokens) and the MCP server (cb_app.mcp_tools, mcp/mcp.h, docs/PLATFORM.md 2.13: the route, JSON-RPC, the
// Origin rule, the token check, the argument checks). The app's whole part is a table of two tools and their two
// functions, and a table of its own in the platform's store (todo_store.c). It has no JSON of its own.
//
// THE ROUTE (the platform's, at CBASE_OAUTH_RESOURCE_PATH, /mcp by default). POST takes one JSON-RPC message:
//   initialize                the protocol version (the client's when it is one of 2025-11-25, 2025-06-18 and
//                             2025-03-26, else 2025-11-25), capabilities {tools}, serverInfo "mcp-todo"
//   notifications/initialized and every other notification, and a client's answer: 202, no body
//   ping                      {}
//   tools/list, tools/call    add_todo(text) and list_todos(), the signed-in person's own list
//   any other request         JSON-RPC error -32601
// GET /mcp is 405 (there is no server-to-client stream); the server keeps no MCP session.
//
// ORIGIN (the MCP transport rule against DNS rebinding): a request that carries an Origin header is refused 403
// unless the origin is listed in the deployment's CBASE_ALLOWED_ORIGINS (or the app's cors_origins, none here). A
// client that is not a browser page (Claude's connectors call from the provider's servers, the SDKs from node,
// curl) sends none. The check comes before the token check, so a rebound page learns nothing.
//
// THE TABLE. todo_store.c: mcp_todos(id, user_id, text, created_at) in the app's cb_store_app, so every store opened
// anywhere holds it (serve, a test, a tool). The rows are per person (the token's user id). The example is the
// local provider's: on a store that is not the local one the tools answer an error (todo_store_usable).
//
// RUN IT. CBASE_DEV=1 CBASE_PUBLIC_URL=http://127.0.0.1:8642 CBASE_JWT_SECRET=<32 or more bytes> build/cbase serve,
// then make an account (POST /v1/auth/signup, auth_wire.h) and point a client at http://127.0.0.1:8642/mcp.
// Outside dev the public URL is https, behind a TLS front (docs/OAUTH.md).
#include "todo_store.h"

#include "cbase/app.h"
#include "mcp/mcp.h"
#include "util/clock.h"
#include "util/err.h"
#include "util/log.h"
#include "util/str.h"

#define TODO_TEXT_MAX 500   // the text of a todo, bytes

// add_todo(text): the text is a string of at most 500 bytes (the platform holds the call to that before this runs).
static int add_todo(cb_ctx *ctx, const cb_user *who, cb_mcp_val args, cb_mcp_result *out) {
    if (!todo_store_usable(ctx->store)) {
        cb_mcp_fail(out, "the todo list needs the SQL store");
        return CB_OK;
    }
    char text[TODO_TEXT_MAX + 1];
    if (cb_mcp_arg_str(args, "text", text, sizeof text, NULL) != CB_OK || !text[0]) {
        cb_mcp_fail(out, "the text must be 1 to 500 bytes");
        return CB_OK;
    }
    int rc = todo_add(ctx->store, who->id, text, cb_now_ms());
    if (rc == CB_OK) {
        cb_mcp_textf(out, "added");
    } else if (rc == CB_E_FULL) {
        cb_mcp_fail(out, "the list is full (200 items)");
    } else {
        CB_WARN("mcp-todo", "add_todo failed: %s", cb_strerror(rc));
        cb_mcp_fail(out, "the item could not be saved, try again");
    }
    return CB_OK;
}

static int list_todos(cb_ctx *ctx, const cb_user *who, cb_mcp_val args, cb_mcp_result *out) {
    if (!todo_store_usable(ctx->store)) {
        cb_mcp_fail(out, "the todo list needs the SQL store");
        return CB_OK;
    }
    cb_buf lines;
    cb_buf_init(&lines);
    int n = 0;
    int rc = todo_list(ctx->store, who->id, &lines, &n);
    if (rc != CB_OK) {
        CB_WARN("mcp-todo", "list_todos failed: %s", cb_strerror(rc));
        cb_mcp_fail(out, "the list could not be read, try again");
    } else if (n == 0) {
        cb_mcp_textf(out, "no items");
    } else {
        cb_mcp_text(out, cb_buf_cstr(&lines), lines.len);
    }
    cb_buf_free(&lines);
    return CB_OK;
}

static const cb_mcp_param ADD_TODO[] = {
    { .name = "text", .kinds = CB_MCP_STRING, .description = "What there is to do.", .required = true, .max_len = TODO_TEXT_MAX },
};

static const cb_mcp_tool TOOLS[] = {
    { .name = "add_todo", .description = "Adds an item to the signed-in person's todo list.", .params = ADD_TODO, .n_params = 1,
      .fn = add_todo },
    { .name = "list_todos", .description = "Lists the signed-in person's todo items, oldest first.", .flags = CB_MCP_READ_ONLY,
      .fn = list_todos },
};

static const cb_app MCP_TODO_APP = {
    .name = "mcp-todo",
    .health_route = true,
    .auth_routes = true,
    .oauth_server = true,
    .account_domain = "mcp-todo.local",
    .store = &TODO_STORE,
    .mcp_tools = TOOLS,
    .n_mcp_tools = (int)(sizeof TOOLS / sizeof TOOLS[0]),
    .mcp_max_body = 16 * 1024,   // the cap the hand-rolled route had: a todo is 500 bytes
};

const cb_app *const cb_main_app = &MCP_TODO_APP;
