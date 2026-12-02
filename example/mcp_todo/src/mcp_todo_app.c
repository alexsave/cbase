// mcp_todo_app.c - a todo list an MCP client reaches at POST /mcp (Model Context Protocol, Streamable HTTP, no
// streaming), signed in through the platform's OAuth authorization server.
//
// WHAT IT SHOWS. The platform does the OAuth (cb_app.oauth_server: discovery, registration, the login and consent
// pages, tokens); the app's whole part is one call at the top of its route, cb_oauth_require(), which answers the
// 401 an MCP client starts its sign-in from and gives back who the token is for. Everything after it is the app's:
// JSON-RPC (mcp_json.c holds the JSON), two tools, and a table of its own in the platform's store (todo_store.c).
//
// THE ROUTE. POST /mcp takes one JSON-RPC message:
//   initialize                the protocol version (the client's when it is one of 2025-11-25, 2025-06-18 and
//                             2025-03-26, else 2025-11-25), capabilities {tools}, serverInfo "mcp-todo"
//   notifications/initialized and every other notification, and a client's answer: 202, no body
//   ping                      {}
//   tools/list, tools/call    add_todo(text) and list_todos(), the signed-in person's own list
//   any other request         JSON-RPC error -32601
// GET /mcp is 405 (there is no server-to-client stream); the server keeps no MCP session.
//
// ORIGIN (the MCP transport rule against DNS rebinding): a request that carries an Origin header is refused 403
// unless the header is listed in MCP_TODO_ALLOWED_ORIGINS (a comma list of origins as a browser writes them,
// "https://app.example"); with none listed, every request that has an Origin is refused. A client that is not a
// browser page (Claude's connectors call from the provider's servers, the SDKs from node, curl) sends none. The
// check comes before the token check, so a rebound page learns nothing.
//
// THE TABLE. todo_store.c: mcp_todos(id, user_id, text, created_at) in the app's cb_store_app, so every store opened
// anywhere holds it (serve, a test, a tool). The rows are per person (the token's user id). The example is the
// local provider's: on a store that is not the local one the tools answer an error (todo_store_usable).
//
// RUN IT. CBASE_DEV=1 CBASE_PUBLIC_URL=http://127.0.0.1:8642 CBASE_JWT_SECRET=<32 or more bytes> build/cbase serve,
// then make an account (POST /v1/auth/signup, auth_wire.h) and point a client at http://127.0.0.1:8642/mcp.
// Outside dev the public URL is https, behind a TLS front (docs/OAUTH.md).
#include "mcp_json.h"
#include "todo_store.h"

#include "cbase/app.h"
#include "net/http.h"
#include "oauth/oauth.h"
#include "util/clock.h"
#include "util/err.h"
#include "util/log.h"
#include "util/str.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MCP_BODY_MAX      (16 * 1024)

// ---- the app's settings ------------------------------------------------------------------------------

static char g_origins[512];   // MCP_TODO_ALLOWED_ORIGINS, read once at boot

static int app_config(struct cb_config *cfg, char *err, size_t cap) {
    const char *v = getenv("MCP_TODO_ALLOWED_ORIGINS");
    if (!v) v = "";
    if (strlen(v) >= sizeof g_origins) {
        snprintf(err, cap, "MCP_TODO_ALLOWED_ORIGINS is longer than %zu bytes", sizeof g_origins - 1);
        return CB_E_INVALID;
    }
    for (const char *p = v; *p;) {
        size_t n = strcspn(p, ",");
        if (n == 0 || (strncmp(p, "http://", 7) != 0 && strncmp(p, "https://", 8) != 0) || memchr(p, ' ', n)) {
            snprintf(err, cap, "MCP_TODO_ALLOWED_ORIGINS=%s: a comma list of origins such as https://app.example", v);
            return CB_E_INVALID;
        }
        p += n + (p[n] == ',');
    }
    snprintf(g_origins, sizeof g_origins, "%s", v);
    return CB_OK;
}

// Is `origin` one of the listed origins, byte for byte (a browser writes the same bytes every time)?
static bool origin_listed(const char *origin) {
    size_t on = strlen(origin);
    for (const char *p = g_origins; *p;) {
        size_t n = strcspn(p, ",");
        if (n == on && memcmp(p, origin, n) == 0) return true;
        p += n + (p[n] == ',');
    }
    return false;
}

// ---- the route ---------------------------------------------------------------------------------------

static void json_reply(cb_http_res *res, int status, const cb_buf *b) {
    cb_res_send(res, status, "application/json", b->p, b->len);
    cb_res_header(res, "Cache-Control", "no-store");
}

static void reply_error(cb_http_res *res, int status, const char *id, int code, const char *message) {
    cb_buf b;
    cb_buf_init(&b);
    mcp_write_error(&b, id, code, message);
    json_reply(res, status, &b);
    cb_buf_free(&b);
}

static bool supported_version(const char *v) {
    return strcmp(v, "2025-11-25") == 0 || strcmp(v, "2025-06-18") == 0 || strcmp(v, "2025-03-26") == 0;
}

// A request with an Origin the app did not list is refused before anything else (the file's ORIGIN).
static bool origin_ok(const cb_http_req *req, cb_http_res *res) {
    const char *origin = cb_http_header_get(req, "Origin");
    if (!origin || origin_listed(origin)) return true;
    cb_res_text(res, 403, "origin not allowed\n");
    cb_res_header(res, "Cache-Control", "no-store");
    return false;
}

static void tool_call(cb_ctx *ctx, const cb_user *who, const mcp_msg *m, cb_http_res *res) {
    cb_buf b;
    cb_buf_init(&b);
    if (!todo_store_usable(ctx->store)) {
        mcp_write_tool_text(&b, m->id, "the todo list needs the SQL store", true);
    } else if (strcmp(m->tool, "add_todo") == 0) {
        if (!m->text_given) {
            mcp_write_error(&b, m->id, MCP_ERR_PARAMS, "add_todo takes the text of the item");
        } else if (m->text_too_long || m->text[0] == 0) {
            mcp_write_tool_text(&b, m->id, "the text must be 1 to 500 bytes", true);
        } else {
            int rc = todo_add(ctx->store, who->id, m->text, cb_now_ms());
            if (rc == CB_OK) mcp_write_tool_text(&b, m->id, "added", false);
            else if (rc == CB_E_FULL) mcp_write_tool_text(&b, m->id, "the list is full (200 items)", true);
            else {
                CB_WARN("mcp-todo", "add_todo failed: %s", cb_strerror(rc));
                mcp_write_tool_text(&b, m->id, "the item could not be saved, try again", true);
            }
        }
    } else if (strcmp(m->tool, "list_todos") == 0) {
        cb_buf lines;
        cb_buf_init(&lines);
        int n = 0;
        int rc = todo_list(ctx->store, who->id, &lines, &n);
        if (rc != CB_OK) {
            CB_WARN("mcp-todo", "list_todos failed: %s", cb_strerror(rc));
            mcp_write_tool_text(&b, m->id, "the list could not be read, try again", true);
        } else {
            mcp_write_tool_text(&b, m->id, n ? cb_buf_cstr(&lines) : "no items", false);
        }
        cb_buf_free(&lines);
    } else {
        mcp_write_error(&b, m->id, MCP_ERR_PARAMS, "unknown tool");
    }
    json_reply(res, 200, &b);
    cb_buf_free(&b);
}

static void h_mcp_post(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    if (!origin_ok(req, res)) return;
    cb_user who;
    if (!cb_oauth_require(ctx, req, res, "mcp", &who)) return;

    const char *pv = cb_http_header_get(req, "MCP-Protocol-Version");
    if (pv && !supported_version(pv)) {
        reply_error(res, 400, NULL, MCP_ERR_INVALID, "unsupported MCP-Protocol-Version");
        return;
    }
    mcp_msg m;
    mcp_kind kind = mcp_parse((const char *)req->body, req->body_len, &m);
    if (kind == MCP_BAD) {
        if (m.bad_json) reply_error(res, 400, NULL, MCP_ERR_PARSE, "the body is not JSON");
        else reply_error(res, 400, NULL, MCP_ERR_INVALID, "the body is not one JSON-RPC message");
        return;
    }
    if (kind != MCP_REQUEST) {   // a notification (notifications/initialized) or a client's answer
        cb_res_status(res, 202);
        cb_res_header(res, "Cache-Control", "no-store");
        return;
    }

    cb_buf b;
    cb_buf_init(&b);
    if (strcmp(m.method, "initialize") == 0) {
        mcp_write_initialize(&b, m.id, supported_version(m.protocol_version) ? m.protocol_version : "2025-11-25");
    } else if (strcmp(m.method, "ping") == 0) {
        mcp_write_empty_result(&b, m.id);
    } else if (strcmp(m.method, "tools/list") == 0) {
        mcp_write_tools_list(&b, m.id);
    } else if (strcmp(m.method, "tools/call") == 0) {
        tool_call(ctx, &who, &m, res);
        cb_buf_free(&b);
        return;
    } else {
        mcp_write_error(&b, m.id, MCP_ERR_NO_METHOD, "method not found");
    }
    json_reply(res, 200, &b);
    cb_buf_free(&b);
}

// There is no stream from the server (the transport allows a 405 for it).
static void h_mcp_get(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    if (!origin_ok(req, res)) return;
    cb_res_text(res, 405, "POST only\n");
    cb_res_header(res, "Allow", "POST");
    cb_res_header(res, "Cache-Control", "no-store");
}

static const cb_route ROUTES[] = {
    { .method = "POST", .pattern = "/mcp", .flags = CB_ROUTE_POOL, .fn = h_mcp_post, .max_body = MCP_BODY_MAX },
    { .method = "GET", .pattern = "/mcp", .flags = CB_ROUTE_POOL, .fn = h_mcp_get },
};
static const cb_route_list ROUTE_LIST = { ROUTES, (int)(sizeof ROUTES / sizeof ROUTES[0]) };
static const cb_route_list *const ROUTE_LISTS[] = { &ROUTE_LIST };

static const cb_app MCP_TODO_APP = {
    .name = "mcp-todo",
    .routes = ROUTE_LISTS,
    .n_route_lists = 1,
    .health_route = true,
    .auth_routes = true,
    .oauth_server = true,
    .account_domain = "mcp-todo.local",
    .store = &TODO_STORE,
    .config = app_config,
};

const cb_app *const cb_main_app = &MCP_TODO_APP;
