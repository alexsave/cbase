// mcp.h - a Model Context Protocol server of tools, as data (docs/PLATFORM.md 2.13).
//
// An app declares a table of tools (cbase/app.h mcp_tools) and the platform serves them at the
// OAuth resource path (CBASE_OAUTH_RESOURCE_PATH, /mcp by default), behind the platform's OAuth
// authorization server (cb_app.oauth_server, which boot requires). The transport is MCP's
// Streamable HTTP with one JSON answer per POST: no session, no server-sent events, no resources,
// prompts or sampling, no paging. The app's code never sees JSON: a tool reads its arguments with
// the getters below and writes its answer with the result calls; core_json.c holds every shape.
//
// "params.arguments" absent is the empty object {}; present, it must be an object, so "arguments": null is
// refused (-32602 "params.arguments must be an object") like any other value that is not one.
//
// A TOOL is a name, a description, a table of parameters and a function. tools/list writes each
// tool's inputSchema from the parameter table, and tools/call holds the arguments to the same table
// before the function runs, so a function sees only arguments of the kinds it declared (a required
// one present, a string within its max_len and enum and holding no NUL, an object's known members of
// their kinds, a strict object's members all known). A refusal is JSON-RPC -32602 naming the
// parameter's path ("argument opts.tags[2]: must be string"); then cb_app.mcp_before runs, then the
// function.
//
//     static const char *const COLOURS[] = { "red", "green", NULL };
//     static const cb_mcp_param PAINT[] = {
//         { .name = "colour", .kinds = CB_MCP_STRING, .required = true, .enum_values = COLOURS },
//         { .name = "coats", .kinds = CB_MCP_INTEGER | CB_MCP_NULL, .description = "1 when null" },
//     };
//     static int paint(cb_ctx *ctx, const cb_user *who, cb_mcp_val args, cb_mcp_result *out) {
//         char colour[8];
//         int64_t coats = 1;
//         cb_mcp_arg_str(args, "colour", colour, sizeof colour, NULL);   // CB_OK: validated
//         cb_mcp_arg_i64(args, "coats", &coats);                         // absent or null: stays 1
//         cb_mcp_textf(out, "painted %s, %lld coats", colour, (long long)coats);
//         return CB_OK;
//     }
//     static const cb_mcp_tool TOOLS[] = {
//         { .name = "paint", .description = "Paints the wall.", .params = PAINT, .n_params = 2,
//           .flags = CB_MCP_IDEMPOTENT, .fn = paint },
//     };
//
// THE FUNCTION answers CB_OK having written its result: text blocks (cb_mcp_text, cb_mcp_textf),
// optionally structuredContent (cb_mcp_obj ... cb_mcp_end), and cb_mcp_fail for a tool that ran and
// failed (isError: the model reads the message), or cb_mcp_bad_args for arguments the table could not
// say were wrong (JSON-RPC -32602 instead of a result). Any other answer is -32603 "internal error"
// to the client, logged with the tool's name and the code, and nothing else of it is sent.
//
// THE EDGE (core_json.c, before any tool runs): a body that is not strict JSON is -32700 with a null
// id: invalid UTF-8, a lone or misordered surrogate escape, a key twice in one object, nesting deeper
// than CB_MCP_DEPTH_MAX, anything after the value. Valid JSON that is not one JSON-RPC 2.0 message (a
// batch, no "jsonrpc": "2.0", an id that is not a string or a number, neither a method nor a
// result or error) is -32600 with a null id. A value a tool is handed has passed these rules.
#ifndef CB_MCP_H
#define CB_MCP_H

#include "auth/auth.h"
#include "ctx.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// The kinds of a JSON value, as a parameter's mask and as cb_mcp_kind_of answers.
#define CB_MCP_STRING  0x01
#define CB_MCP_INTEGER 0x02
#define CB_MCP_NUMBER  0x04
#define CB_MCP_BOOLEAN 0x08
#define CB_MCP_OBJECT  0x10
#define CB_MCP_ARRAY   0x20
#define CB_MCP_NULL    0x40

#define CB_MCP_DEPTH_MAX  16          // containers nested in a request body
// Levels of parameters a table may nest. A parameter at depth d (a tool's own are 1) holds a value at
// body depth d + 3: the top object is 1, "params" 2, "arguments" 3, and the member of arguments that
// a depth 1 parameter reads is a value at 4. A table deeper than CB_MCP_DEPTH_MAX - 3 could be called
// with no argument that the edge's own depth limit lets through.
#define CB_MCP_PARAM_DEPTH_MAX (CB_MCP_DEPTH_MAX - 3)
#define CB_MCP_RESULT_MAX (8u << 20)  // a tools/call answer's bytes, at most

// One JSON value's bytes in the request (not NUL-ended, never copied); n == 0: absent.
typedef struct { const char *p; size_t n; } cb_mcp_val;
typedef struct cb_mcp_result cb_mcp_result;   // a tool's answer being written (opaque)

// A PARAMETER: one member of the arguments object (or of an object parameter, or an array's element).
// A value of an INTEGER kind also fits a NUMBER mask (an integer is a number), never the reverse.
typedef struct cb_mcp_param {
    const char *name;                       // the member's name, 1..64 bytes of [A-Za-z0-9_-] like a tool's (an items element's is unused)
    unsigned    kinds;                      // CB_MCP_* mask, at least one
    const char *description;                // or NULL
    bool        required;                   // absent refused; null is governed by kinds
    const char *const *enum_values;         // strings only, NULL-terminated, or NULL
    int         max_len;                    // strings: bytes; arrays: items; 0 none
    const struct cb_mcp_param *items;       // ARRAY: element (required when ARRAY is the one non-null kind)
    const struct cb_mcp_param *props;       // OBJECT: known members
    int         n_props;
    bool        strict;                     // OBJECT: unknown members refused (default tolerated, ignored)
} cb_mcp_param;

typedef int (*cb_mcp_fn)(cb_ctx *ctx, const cb_user *who, cb_mcp_val args, cb_mcp_result *out);

// A tool's hints, written as its annotations (a client shows or confirms by them; they promise nothing).
#define CB_MCP_READ_ONLY   0x1   // annotations.readOnlyHint
#define CB_MCP_DESTRUCTIVE 0x2   // destructiveHint
#define CB_MCP_IDEMPOTENT  0x4   // idempotentHint
#define CB_MCP_SLOW        0x8   // waits on a remote: the MCP route runs on the slow pool (below)
#define CB_MCP_STRICT      0x10  // a call whose arguments hold a member the params do not name is refused, as a param's .strict refuses one inside it

// A TOOL. SLOW: a router picks a route's pool before the body is read, so it cannot know which tool
// a POST calls; when any tool of the table is SLOW, every call (and initialize, ping, tools/list)
// runs on the slow pool (cbase/app.h slow_workers, slow_queue, slow_full), else on the request pool.
typedef struct cb_mcp_tool {
    const char *name;          // [A-Za-z0-9_-], 1..64, unique
    const char *title;         // or NULL
    const char *description;
    const cb_mcp_param *params; int n_params;
    unsigned    flags;
    cb_mcp_fn   fn;
} cb_mcp_tool;

// ---- reading the arguments ------------------------------------------------------------------------------
// Every getter answers CB_OK, CB_E_NOT_FOUND (absent), CB_E_NULL (present and null) or CB_E_INVALID
// (another kind), and leaves *out untouched on anything but CB_OK.

// An object's member by its name (compared unescaped), or absent when obj is no object or has none.
cb_mcp_val cb_mcp_get(cb_mcp_val obj, const char *key);
// 0 absent, else exactly one CB_MCP_*: an integral JSON number (no fraction, no exponent, fits int64)
// is INTEGER, any other number NUMBER.
unsigned   cb_mcp_kind_of(cb_mcp_val v);
// A string, unescaped, into out with a NUL and its length in *len (len may be NULL). CB_E_FULL when it
// does not fit in cap-1 bytes: out is "" then, never a part of the string. CB_E_INVALID also for a
// string that holds a NUL (\u0000), which no C string can carry.
int cb_mcp_str(cb_mcp_val v, char *out, size_t cap, size_t *len);
// An INTEGER kind's value, exactly: 1 and -1, never 1.0, 1e3 or 9223372036854775808 (CB_E_INVALID).
int cb_mcp_i64(cb_mcp_val v, int64_t *out);
// Any number (INTEGER or NUMBER) as the nearest double; one past the double range is CB_E_INVALID.
int cb_mcp_f64(cb_mcp_val v, double *out);
int cb_mcp_bool(cb_mcp_val v, bool *out);

// AN ARRAY's elements in order: for (cb_mcp_iter it = cb_mcp_iter_of(v); cb_mcp_next(&it, &el);) ...
// err is CB_OK, or the code of why there is nothing to walk (as the getters answer, the value itself).
typedef struct { const char *p, *end; int err; } cb_mcp_iter;
cb_mcp_iter cb_mcp_iter_of(cb_mcp_val arr);
bool cb_mcp_next(cb_mcp_iter *it, cb_mcp_val *el);
// The elements of an array, or the getters' code (< 0) when it is none.
int  cb_mcp_len(cb_mcp_val arr);

// The getters on a member of args: cb_mcp_str(cb_mcp_get(args, key), ...) and so on.
int cb_mcp_arg_str(cb_mcp_val args, const char *key, char *out, size_t cap, size_t *len);
int cb_mcp_arg_i64(cb_mcp_val args, const char *key, int64_t *out);
int cb_mcp_arg_f64(cb_mcp_val args, const char *key, double *out);
int cb_mcp_arg_bool(cb_mcp_val args, const char *key, bool *out);

// ---- writing the result ---------------------------------------------------------------------------------
// The calls never fail: out of memory, or past CB_MCP_RESULT_MAX, the call answers -32603 instead.

void cb_mcp_text(cb_mcp_result *r, const char *s, size_t n);   // a new text content block
void cb_mcp_textf(cb_mcp_result *r, const char *fmt, ...)      // printf appended to the current (last) text block, a new one if none
    __attribute__((format(printf, 2, 3)));
void cb_mcp_fail(cb_mcp_result *r, const char *msg);           // isError true, msg as a text block
void cb_mcp_bad_args(cb_mcp_result *r, const char *msg);       // answer JSON-RPC -32602 instead of a result
// STRUCTURED CONTENT, an object written as it goes. key is the member's name inside an object and NULL
// inside an array. The first call opens the top object (cb_mcp_obj(r, NULL) is only that); what is
// left open at the end is closed. A key inside an array, or none inside an object, is -32603.
void cb_mcp_obj(cb_mcp_result *r, const char *key);            // begin an object
void cb_mcp_arr(cb_mcp_result *r, const char *key);
void cb_mcp_end(cb_mcp_result *r);
void cb_mcp_kstr(cb_mcp_result *r, const char *key, const char *s, size_t n);
void cb_mcp_ki64(cb_mcp_result *r, const char *key, int64_t v);
void cb_mcp_kf64(cb_mcp_result *r, const char *key, double v);   // the shortest text that reads back the same; NaN and infinity are null
void cb_mcp_kbool(cb_mcp_result *r, const char *key, bool v);
void cb_mcp_knull(cb_mcp_result *r, const char *key);

// ---- the platform's side (boot.c, routes.c) -------------------------------------------------------------

// Boot's check of the app's MCP declaration: CB_OK, or CB_E_INVALID with a sentence in err. Refused:
// tools without cb_app.oauth_server; a tool whose name is empty, longer than 64 bytes, has a byte
// outside [A-Za-z0-9_-] or repeats, that has no function or an unknown flag; a parameter table that
// is malformed (a name missing, too long, outside that set or repeated, no kinds or an unknown one, enum_values beside
// no STRING kind, beside a kind other than STRING and NULL, or with no value, max_len below 0 or beside neither STRING nor ARRAY, items beside
// no ARRAY kind or missing where ARRAY is the one non-null kind, props or strict beside no OBJECT
// kind, nesting deeper than CB_MCP_PARAM_DEPTH_MAX); mcp_max_body over CB_ROUTE_MAX_BODY; an mcp_icon_png that is not a
// square PNG of at most 10000 bytes, or has no mcp_icon_len.
int cb_mcp_check(const cb_app *app, char *err, size_t cap);
// Registers POST and GET at the resource path when the app declares tools. CB_OK or the router's code.
int cb_mcp_routes(cb_ctx *ctx);

#endif
