// mcp.c - the MCP server's logic (mcp.h): boot's check of the tool table, the route, the order of a
// request's checks, the dispatch of the methods and the validation of a call's arguments against
// its table. Every JSON byte is core_json.c's: this file hands it spans and structs.
#include "mcp/mcp.h"

#include "config.h"
#include "core_json.h"
#include "cbase/app.h"
#include "net/router.h"
#include "oauth/oauth.h"
#include "util/err.h"
#include "util/log.h"
#include "util/str.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MCP_NAME_MAX   64
#define MCP_FLAGS_ALL  (CB_MCP_READ_ONLY | CB_MCP_DESTRUCTIVE | CB_MCP_IDEMPOTENT | CB_MCP_SLOW | CB_MCP_STRICT)
#define MCP_KINDS_ALL  (CB_MCP_STRING | CB_MCP_INTEGER | CB_MCP_NUMBER | CB_MCP_BOOLEAN | CB_MCP_OBJECT | CB_MCP_ARRAY | CB_MCP_NULL)
#define MCP_BODY_DEFAULT ((size_t)1 << 20)
#define MCP_PATH_MAX   160   // a parameter's path in a refusal ("filter.tags[3]")

// The protocol revisions this server speaks, newest first: the first is the one it offers.
static const char *const VERSIONS[] = { "2025-11-25", "2025-06-18", "2025-03-26" };

static bool version_supported(const char *v) {
    for (size_t i = 0; i < sizeof VERSIONS / sizeof VERSIONS[0]; i++)
        if (strcmp(v, VERSIONS[i]) == 0) return true;
    return false;
}

// ---- boot's check -------------------------------------------------------------------------------------

// A tool's name and a parameter's: 1..64 bytes of [A-Za-z0-9_-]. A refusal's path joins parameter names
// with '.' and "[i]" ("filter.tags[2]"), so a name holding either would make a path ambiguous.
static bool name_ok(const char *s) {
    size_t n = s ? strlen(s) : 0;
    if (n == 0 || n > MCP_NAME_MAX) return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) return false;
    }
    return true;
}

static int check_params(const cb_mcp_param *ps, int n, int depth, const char *where, char *err, size_t cap);

// One parameter (an items element when `item`), at `depth` (a tool's own are 1).
static int check_param(const cb_mcp_param *p, bool item, int depth, const char *where, char *err, size_t cap) {
    const char *name = item ? "(items)" : p->name;
    if (depth > CB_MCP_PARAM_DEPTH_MAX) {
        snprintf(err, cap, "%s: parameter %s nests deeper than %d", where, name, CB_MCP_PARAM_DEPTH_MAX);
        return CB_E_INVALID;
    }
    if (!item && !name_ok(p->name)) {
        snprintf(err, cap, "%s: a parameter's name is 1 to %d bytes of A-Z, a-z, 0-9, _ and -", where, MCP_NAME_MAX);
        return CB_E_INVALID;
    }
    const char *why = NULL;
    unsigned k = p->kinds;
    if (k == 0 || (k & ~(unsigned)MCP_KINDS_ALL)) why = "has no kinds, or an unknown one";
    else if (p->enum_values && !(k & CB_MCP_STRING)) why = "has enum_values and no STRING kind";
    else if (p->enum_values && (k & ~(unsigned)(CB_MCP_STRING | CB_MCP_NULL))) why = "has enum_values beside a kind other than STRING and NULL";
    else if (p->enum_values && !p->enum_values[0]) why = "has enum_values with no value";
    else if (p->max_len < 0) why = "has a max_len below 0";
    else if (p->max_len > 0 && !(k & (CB_MCP_STRING | CB_MCP_ARRAY))) why = "has a max_len beside neither STRING nor ARRAY";
    else if (p->items && !(k & CB_MCP_ARRAY)) why = "has items and no ARRAY kind";
    else if (!p->items && (k & ~(unsigned)CB_MCP_NULL) == CB_MCP_ARRAY) why = "is an ARRAY with no items";
    else if ((p->props || p->n_props || p->strict) && !(k & CB_MCP_OBJECT)) why = "has props or strict and no OBJECT kind";
    else if (p->n_props < 0 || (p->n_props > 0 && !p->props)) why = "has n_props without props";
    if (why) {
        snprintf(err, cap, "%s: parameter %s %s", where, name, why);
        return CB_E_INVALID;
    }
    char inner[MCP_PATH_MAX];
    snprintf(inner, sizeof inner, "%s.%s", where, name);
    int rc = CB_OK;
    if (p->items) rc = check_param(p->items, true, depth + 1, inner, err, cap);
    if (rc == CB_OK && p->n_props > 0) rc = check_params(p->props, p->n_props, depth + 1, inner, err, cap);
    return rc;
}

static int check_params(const cb_mcp_param *ps, int n, int depth, const char *where, char *err, size_t cap) {
    if (n < 0 || (n > 0 && !ps)) {
        snprintf(err, cap, "%s: n_params without params", where);
        return CB_E_INVALID;
    }
    for (int i = 0; i < n; i++) {
        int rc = check_param(&ps[i], false, depth, where, err, cap);
        if (rc != CB_OK) return rc;
        for (int j = 0; j < i; j++)
            if (strcmp(ps[j].name, ps[i].name) == 0) {
                snprintf(err, cap, "%s: parameter %s is declared twice", where, ps[i].name);
                return CB_E_INVALID;
            }
    }
    return CB_OK;
}

// A square PNG of at most MCP_ICON_MAX bytes: its signature, then IHDR first, with one width and height.
#define MCP_ICON_MAX 10000
static bool icon_ok(const char *png, const unsigned long *len) {
    static const char SIG[] = "\x89PNG\r\n\x1a\n\0\0\0\rIHDR";
    return len && *len >= 33 && *len <= MCP_ICON_MAX && memcmp(png, SIG, 16) == 0 && memcmp(png + 16, png + 20, 4) == 0;
}

int cb_mcp_check(const cb_app *app, char *err, size_t cap) {
    if (!app || (app->n_mcp_tools == 0 && !app->mcp_tools)) return CB_OK;
    const char *an = app->name ? app->name : "";
    if (app->n_mcp_tools < 0 || (app->n_mcp_tools > 0 && !app->mcp_tools) || (app->n_mcp_tools == 0 && app->mcp_tools)) {
        snprintf(err, cap, "the app %s declares mcp_tools and n_mcp_tools that do not agree", an);
        return CB_E_INVALID;
    }
    if (!app->oauth_server) {
        snprintf(err, cap, "the app %s declares MCP tools (cb_app.mcp_tools), which are served behind the platform's OAuth server, "
                 "and does not declare it (cb_app.oauth_server)", an);
        return CB_E_INVALID;
    }
    if (app->mcp_max_body > CB_ROUTE_MAX_BODY) {
        snprintf(err, cap, "the app %s's mcp_max_body is over %zu bytes (CB_ROUTE_MAX_BODY)", an, (size_t)CB_ROUTE_MAX_BODY);
        return CB_E_INVALID;
    }
    if (app->mcp_icon_png && !icon_ok(app->mcp_icon_png, app->mcp_icon_len)) {
        snprintf(err, cap, "the app %s's mcp_icon_png is not a square PNG of at most %d bytes, with its length in mcp_icon_len", an, MCP_ICON_MAX);
        return CB_E_INVALID;
    }
    for (int i = 0; i < app->n_mcp_tools; i++) {
        const cb_mcp_tool *t = &app->mcp_tools[i];
        if (!name_ok(t->name)) {
            snprintf(err, cap, "the app %s's MCP tool %d is named \"%s\": a tool's name is 1 to %d bytes of A-Z, a-z, 0-9, _ and -", an, i,
                     t->name ? t->name : "", MCP_NAME_MAX);
            return CB_E_INVALID;
        }
        for (int j = 0; j < i; j++)
            if (strcmp(app->mcp_tools[j].name, t->name) == 0) {
                snprintf(err, cap, "the app %s declares the MCP tool %s twice", an, t->name);
                return CB_E_INVALID;
            }
        if (!t->fn) {
            snprintf(err, cap, "the app %s's MCP tool %s has no function", an, t->name);
            return CB_E_INVALID;
        }
        if (t->flags & ~(unsigned)MCP_FLAGS_ALL) {
            snprintf(err, cap, "the app %s's MCP tool %s has an unknown flag (0x%x)", an, t->name, t->flags);
            return CB_E_INVALID;
        }
        char where[MCP_PATH_MAX];
        snprintf(where, sizeof where, "the app %s's MCP tool %s", an, t->name);
        int rc = check_params(t->params, t->n_params, 1, where, err, cap);
        if (rc != CB_OK) return rc;
    }
    return CB_OK;
}

// ---- validating a call's arguments --------------------------------------------------------------------

// "string or null": the names of a mask's kinds, from core_json.c's one table of them.
static const char *kinds_text(unsigned kinds, char *out, size_t cap) {
    size_t at = 0;
    out[0] = 0;
    for (unsigned bit = CB_MCP_STRING; bit <= CB_MCP_NULL; bit <<= 1) {
        if (!(kinds & bit)) continue;
        int k = snprintf(out + at, cap - at, "%s%s", at ? " or " : "", cb_js_mcp_kind_name(bit));
        if (k < 0 || (size_t)k >= cap - at) break;
        at += (size_t)k;
    }
    return out;
}

typedef struct {
    char why[MCP_PATH_MAX + 128];
} refusal;

static bool refuse(refusal *r, const char *path, const char *what) {
    if (path[0]) snprintf(r->why, sizeof r->why, "argument %s: %s", path, what);
    else snprintf(r->why, sizeof r->why, "arguments: %s", what);   // the top level has no name
    return false;
}

static bool valid_object(cb_mcp_val v, const cb_mcp_param *props, int n, bool strict, const char *path, refusal *r);

// One value against its parameter; path names it ("text", "filter.tags[2]").
static bool valid_value(cb_mcp_val v, const cb_mcp_param *p, const char *path, refusal *r) {
    unsigned k = cb_mcp_kind_of(v);
    unsigned allowed = p->kinds;
    if (allowed & CB_MCP_NUMBER) allowed |= CB_MCP_INTEGER;   // an integer is a number
    if (!(k & allowed)) {
        char want[96], what[128];
        snprintf(what, sizeof what, "must be %s", kinds_text(p->kinds, want, sizeof want));
        return refuse(r, path, what);
    }
    if (k == CB_MCP_STRING) {
        size_t len;
        // Distinct from cb_mcp_str's own NUL refusal (CB_E_INVALID to a getter, so -32603 from the tool's
        // function): this one is the client's argument, answered -32602 before any function runs. Both stay.
        if (cb_js_mcp_str_len(v, &len) != CB_OK) return refuse(r, path, "holds a NUL character");
        if (p->max_len > 0 && len > (size_t)p->max_len) {
            char what[64];
            snprintf(what, sizeof what, "is longer than %d bytes", p->max_len);
            return refuse(r, path, what);
        }
        if (p->enum_values) {
            char *s = malloc(len + 1);
            bool found = false;
            if (s && cb_mcp_str(v, s, len + 1, NULL) == CB_OK)
                for (const char *const *e = p->enum_values; *e && !found; e++) found = strcmp(*e, s) == 0;
            free(s);
            if (!found) return refuse(r, path, "is not one of the allowed values");
        }
    } else if (k == CB_MCP_ARRAY) {
        int count = cb_mcp_len(v);
        if (p->max_len > 0 && count > p->max_len) {
            char what[64];
            snprintf(what, sizeof what, "has more than %d items", p->max_len);
            return refuse(r, path, what);
        }
        if (p->items) {
            int i = 0;
            cb_mcp_val el;
            for (cb_mcp_iter it = cb_mcp_iter_of(v); cb_mcp_next(&it, &el); i++) {
                char inner[MCP_PATH_MAX];
                snprintf(inner, sizeof inner, "%s[%d]", path, i);
                if (!valid_value(el, p->items, inner, r)) return false;
            }
        }
    } else if (k == CB_MCP_OBJECT) {
        return valid_object(v, p->props, p->n_props, p->strict, path, r);
    }
    return true;
}

static bool valid_object(cb_mcp_val v, const cb_mcp_param *props, int n, bool strict, const char *path, refusal *r) {
    for (int i = 0; i < n; i++) {
        const cb_mcp_param *p = &props[i];
        char inner[MCP_PATH_MAX];
        snprintf(inner, sizeof inner, "%s%s%s", path, path[0] ? "." : "", p->name);
        cb_mcp_val m = cb_mcp_get(v, p->name);
        if (m.n == 0) {
            if (p->required) return refuse(r, inner, "is required");
            continue;
        }
        if (!valid_value(m, p, inner, r)) return false;
    }
    char unknown[MCP_NAME_MAX + 1];
    if (strict && cb_js_mcp_first_unknown(v, props, n, unknown, sizeof unknown)) {
        char what[MCP_NAME_MAX + 32];
        snprintf(what, sizeof what, "has an unknown member \"%s\"", unknown);
        return refuse(r, path, what);
    }
    return true;
}

// ---- the answers --------------------------------------------------------------------------------------

static void send_json(cb_http_res *res, int status, cb_buf *b) {
    if (b->oom) {
        cb_res_text(res, 500, "out of memory\n");
        cb_res_header(res, "Cache-Control", "no-store");
        return;
    }
    cb_res_send(res, status, "application/json", b->p, b->len);
    cb_res_header(res, "Cache-Control", "no-store");
}

static void send_error(cb_http_res *res, int status, cb_span id, int code, const char *message) {
    cb_buf b;
    cb_buf_init(&b);
    if (cb_js_mcp_error(&b, id, code, message) != CB_OK) b.oom = true;
    send_json(res, status, &b);
    cb_buf_free(&b);
}

static const cb_span NO_ID = { NULL, 0 };

static const cb_mcp_tool *tool_named(const cb_app *app, const char *name) {
    for (int i = 0; i < app->n_mcp_tools; i++)
        if (strcmp(app->mcp_tools[i].name, name) == 0) return &app->mcp_tools[i];
    return NULL;
}

static void tools_call(cb_ctx *ctx, const cb_user *who, const cb_js_mcp_msg *m, cb_http_res *res) {
    const cb_app *app = ctx->app;
    char name[MCP_NAME_MAX + 1];
    if (cb_mcp_arg_str(m->params, "name", name, sizeof name, NULL) != CB_OK) {
        send_error(res, 200, m->id, CB_MCP_ERR_PARAMS, "params.name must be the name of a tool");
        return;
    }
    const cb_mcp_tool *tool = tool_named(app, name);
    if (!tool) {
        send_error(res, 200, m->id, CB_MCP_ERR_PARAMS, "unknown tool");
        return;
    }
    static const char EMPTY[] = "{}";
    cb_mcp_val args = cb_mcp_get(m->params, "arguments");
    if (args.n == 0) args = (cb_mcp_val){ EMPTY, 2 };   // absent arguments are an empty object
    if (cb_mcp_kind_of(args) != CB_MCP_OBJECT) {
        send_error(res, 200, m->id, CB_MCP_ERR_PARAMS, "params.arguments must be an object");
        return;
    }
    refusal why;
    if (!valid_object(args, tool->params, tool->n_params, (tool->flags & CB_MCP_STRICT) != 0, "", &why)) {
        send_error(res, 200, m->id, CB_MCP_ERR_PARAMS, why.why);
        return;
    }
    cb_mcp_result *r = cb_js_mcp_result_new();
    if (!r) {
        send_error(res, 500, m->id, CB_MCP_ERR_INTERNAL, "internal error");
        return;
    }
    int rc = CB_OK;
    if (app->mcp_before) app->mcp_before(ctx, who, tool, r);
    // A gate that failed the call or refused its arguments has answered it; a preamble has not.
    if (!cb_js_mcp_result_failed(r) && !cb_js_mcp_result_bad_args(r)) rc = tool->fn(ctx, who, args, r);
    cb_buf b;
    cb_buf_init(&b);
    if (rc != CB_OK) {
        CB_WARN("mcp", "tool %s: %s", tool->name, cb_strerror(rc));
        send_error(res, 200, m->id, CB_MCP_ERR_INTERNAL, "internal error");
    } else if (cb_js_mcp_result_bad_args(r)) {
        send_error(res, 200, m->id, CB_MCP_ERR_PARAMS, cb_js_mcp_result_bad_args(r));
    } else if ((rc = cb_js_mcp_call_result(&b, m->id, r)) == CB_OK) {
        send_json(res, 200, &b);
    } else if (rc == CB_E_FULL) {
        CB_WARN("mcp", "tool %s: its result is over %u bytes", tool->name, (unsigned)CB_MCP_RESULT_MAX);
        send_error(res, 200, m->id, CB_MCP_ERR_INTERNAL, "result too large");
    } else {
        CB_WARN("mcp", "tool %s: its result could not be written (%s)", tool->name,
                rc == CB_E_INVALID ? "a structured call out of place, or text that is not UTF-8" : cb_strerror(rc));
        send_error(res, 200, m->id, CB_MCP_ERR_INTERNAL, "internal error");
    }
    cb_buf_free(&b);
    cb_js_mcp_result_free(r);
}

static void dispatch(cb_ctx *ctx, const cb_user *who, const cb_js_mcp_msg *m, cb_http_res *res) {
    const cb_app *app = ctx->app;
    cb_buf b;
    cb_buf_init(&b);
    int rc = CB_OK;
    if (strcmp(m->method, "initialize") == 0) {
        char pv[32];
        if (cb_mcp_arg_str(m->params, "protocolVersion", pv, sizeof pv, NULL) != CB_OK || !version_supported(pv))
            cb_strlcpy(pv, VERSIONS[0], sizeof pv);
        const cb_js_mcp_server me = {
            .name = app->mcp_name ? app->mcp_name : app->name,
            .title = app->mcp_title,
            .version = ctx->version ? ctx->version : CB_VERSION,
            .description = app->mcp_description,
            .website = app->mcp_website,
            .icon_png = (const unsigned char *)app->mcp_icon_png,
            .icon_len = app->mcp_icon_png ? *app->mcp_icon_len : 0,
        };
        rc = cb_js_mcp_initialize(&b, m->id, pv, &me, app->mcp_instructions);
    } else if (strcmp(m->method, "ping") == 0) {
        rc = cb_js_mcp_empty_result(&b, m->id);
    } else if (strcmp(m->method, "tools/list") == 0) {
        rc = cb_js_mcp_tools_list(&b, m->id, app->mcp_tools, app->n_mcp_tools);
    } else if (strcmp(m->method, "tools/call") == 0) {
        cb_buf_free(&b);
        tools_call(ctx, who, m, res);
        return;
    } else {
        rc = cb_js_mcp_error(&b, m->id, CB_MCP_ERR_NO_METHOD, "method not found");
    }
    if (rc != CB_OK) b.oom = true;
    send_json(res, 200, &b);
    cb_buf_free(&b);
}

// ---- the route ----------------------------------------------------------------------------------------

// An Origin that neither the app nor the deployment lists is refused before anything else (MCP's
// transport rule against DNS rebinding), by the router's own list check.
static bool origin_ok(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    if (cb_router_upgrade_origin_ok(ctx, req)) return true;
    send_error(res, 403, NO_ID, CB_MCP_ERR_INVALID, "origin not allowed");
    return false;
}

static void h_mcp_post(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    if (!origin_ok(ctx, req, res)) return;
    cb_user who;
    if (!cb_oauth_require(ctx, req, res, "mcp", &who)) return;
    const char *pv = cb_http_header_get(req, "MCP-Protocol-Version");
    if (pv && !version_supported(pv)) {
        send_error(res, 400, NO_ID, CB_MCP_ERR_INVALID, "unsupported MCP-Protocol-Version");
        return;
    }
    cb_js_mcp_msg m;
    if (cb_js_mcp_parse((const char *)req->body, req->body_len, &m) != CB_OK) {
        send_error(res, 500, NO_ID, CB_MCP_ERR_INTERNAL, "internal error");
        return;
    }
    switch (m.kind) {
    case CB_JS_MCP_BAD_JSON:
        send_error(res, 400, NO_ID, CB_MCP_ERR_PARSE, "parse error: the body is not strict JSON");
        return;
    case CB_JS_MCP_BAD_RPC:
        send_error(res, 400, NO_ID, CB_MCP_ERR_INVALID, "invalid request: the body is not one JSON-RPC 2.0 message");
        return;
    case CB_JS_MCP_NOTIFICATION:
    case CB_JS_MCP_RESPONSE:   // a notification (notifications/initialized) or a client's answer
        cb_res_status(res, 202);
        cb_res_header(res, "Content-Type", "application/json");
        cb_res_header(res, "Cache-Control", "no-store");
        return;
    case CB_JS_MCP_REQUEST:
        dispatch(ctx, &who, &m, res);
        return;
    }
}

// There is no stream from the server: GET is 405 (the transport allows it).
static void h_mcp_get(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    if (!origin_ok(ctx, req, res)) return;
    send_error(res, 405, NO_ID, CB_MCP_ERR_INVALID, "method not allowed: POST only");
    cb_res_header(res, "Allow", "POST");
}

// The routes outlive the router (router.h), so their pattern is a copy kept here, as oauth_http.c
// keeps its well-known path.
static char     g_path[sizeof ((cb_config *)0)->oauth_resource_path];
static cb_route g_routes[2];

int cb_mcp_routes(cb_ctx *ctx) {
    const cb_app *app = ctx->app;
    if (!app || app->n_mcp_tools <= 0) return CB_OK;
    cb_strlcpy(g_path, ctx->cfg && ctx->cfg->oauth_resource_path[0] ? ctx->cfg->oauth_resource_path : "/mcp", sizeof g_path);
    unsigned pool = CB_ROUTE_POOL;
    for (int i = 0; i < app->n_mcp_tools; i++)
        if (app->mcp_tools[i].flags & CB_MCP_SLOW) pool = CB_ROUTE_SLOW;
    size_t max_body = app->mcp_max_body ? app->mcp_max_body : MCP_BODY_DEFAULT;
    g_routes[0] = (cb_route){ .method = "POST", .pattern = g_path, .flags = pool, .fn = h_mcp_post, .max_body = max_body };
    g_routes[1] = (cb_route){ .method = "GET", .pattern = g_path, .flags = pool, .fn = h_mcp_get };
    return cb_router_add_all(ctx->router, g_routes, 2);
}
