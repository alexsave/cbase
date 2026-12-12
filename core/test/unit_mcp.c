// unit_mcp.c - the MCP server module (mcp/mcp.h, its JSON in core_json.c), in process through cb_handle
// against the in-RAM store (lib_auth_fakestore.c), as unit_oauth_http.c drives the OAuth routes:
//   * the getters' answers (absent, null, another kind, FULL), i64's exactness, the iteration;
//   * the strict edge parse: each refusal of a body that is not strict JSON or not one JSON-RPC message;
//   * the validation of a call's arguments against its table, naming the parameter's path;
//   * the inputSchema written from a table, byte for byte, and tools/list;
//   * mcp_before and the tool's function: order, isError, bad_args, an internal error, the result cap,
//     structuredContent;
//   * the route: the Origin rule, the token, the version header, the body cap, notifications, GET;
//   * boot's check of a table, and where the route runs.
#include "t.h"
#include "cbase/app.h"
#include "cbase/provider.h"

#include "auth/auth.h"
#include "boot.h"
#include "core_json.h"
#include "handler.h"
#include "lib_auth_fakestore.h"
#include "mcp/mcp.h"
#include "net/router.h"
#include "rate_limits.h"
#include "util/clock.h"
#include "util/err.h"
#include "util/json.h"
#include "util/log.h"
#include "util/str.h"

#include <math.h>
#include <stdlib.h>

static cb_mcp_val V(const char *s) { return (cb_mcp_val){ s, strlen(s) }; }

// ---- the getters ----------------------------------------------------------------------------------------

static const char DOC[] =
    "{ \"s\" : \"h\\u00e9llo\", \"n\":null, \"i\":1, \"neg\":-1, \"f\":1.0, \"e\":1e3, \"big\":9223372036854775808,"
    " \"min\":-9223372036854775808, \"max\":9223372036854775807, \"frac\":-2.5, \"b\":true, \"no\":false,"
    " \"z\":\"a\\u0000b\", \"\\u00e9t\\u00e9\":\"summer\", \"huge\":1e400, \"tiny\":1e-400,"
    " \"arr\":[1, {\"x\":[2, 3]}, \"q\", [], null], \"empty\":[], \"o\":{} }";

static void getters_say_absent_null_or_another_kind(void) {
    cb_mcp_val d = V(DOC);
    char out[16] = "keep";
    size_t len = 99;
    T_EQ_INT(cb_mcp_arg_str(d, "s", out, sizeof out, &len), CB_OK);
    T_EQ_STR(out, "h\xc3\xa9llo");
    T_EQ_INT((int)len, 6);
    strcpy(out, "keep");
    T_EQ_INT(cb_mcp_arg_str(d, "missing", out, sizeof out, &len), CB_E_NOT_FOUND);
    T_EQ_STR(out, "keep");   // untouched
    T_EQ_INT(cb_mcp_arg_str(d, "n", out, sizeof out, &len), CB_E_NULL);
    T_EQ_STR(out, "keep");
    T_EQ_INT(cb_mcp_arg_str(d, "i", out, sizeof out, &len), CB_E_INVALID);
    T_EQ_STR(out, "keep");
    T_EQ_INT(cb_mcp_arg_str(d, "arr", out, sizeof out, NULL), CB_E_INVALID);
    // FULL: 6 bytes do not fit in cap-1 = 6, and nothing of the string is left behind.
    T_EQ_INT(cb_mcp_arg_str(d, "s", out, 6, NULL), CB_E_FULL);
    T_EQ_STR(out, "");
    T_EQ_INT(cb_mcp_arg_str(d, "s", out, 7, NULL), CB_OK);
    T_EQ_STR(out, "h\xc3\xa9llo");
    // A NUL inside the string: no C string carries it.
    T_EQ_INT(cb_mcp_arg_str(d, "z", out, sizeof out, NULL), CB_E_INVALID);
    // A surrogate pair written as two escapes is one code point above U+FFFF, in four bytes.
    T_EQ_INT(cb_mcp_str(V("\"\\ud83d\\ude00\""), out, sizeof out, &len), CB_OK);
    T_EQ_MEM(out, len, "\xf0\x9f\x98\x80", 4);
    T_EQ_INT(cb_mcp_str(V("\"a\\uDBFF\\uDFFFb\""), out, sizeof out, &len), CB_OK);   // U+10FFFF, in capitals
    T_EQ_MEM(out, len, "a\xf4\x8f\xbf\xbf" "b", 6);
    // A key is compared unescaped.
    T_EQ_INT(cb_mcp_arg_str(d, "\xc3\xa9t\xc3\xa9", out, sizeof out, NULL), CB_OK);
    T_EQ_STR(out, "summer");
    T_EQ_INT(cb_mcp_arg_str(d, "\xc3\xa9t", out, sizeof out, NULL), CB_E_NOT_FOUND);   // a prefix is not the key
    // Not an object: every member is absent.
    T_EQ_INT(cb_mcp_arg_str(V("[1]"), "s", out, sizeof out, NULL), CB_E_NOT_FOUND);
    T_EQ_INT((int)cb_mcp_get(V("\"s\""), "s").n, 0);

    bool b = false;
    T_EQ_INT(cb_mcp_arg_bool(d, "b", &b), CB_OK);
    T_CHECK(b);
    T_EQ_INT(cb_mcp_arg_bool(d, "no", &b), CB_OK);
    T_CHECK(!b);
    b = true;
    T_EQ_INT(cb_mcp_arg_bool(d, "n", &b), CB_E_NULL);
    T_EQ_INT(cb_mcp_arg_bool(d, "s", &b), CB_E_INVALID);
    T_EQ_INT(cb_mcp_arg_bool(d, "nope", &b), CB_E_NOT_FOUND);
    T_CHECK(b);   // untouched

    T_EQ_INT((int)cb_mcp_kind_of(cb_mcp_get(d, "s")), CB_MCP_STRING);
    T_EQ_INT((int)cb_mcp_kind_of(cb_mcp_get(d, "n")), CB_MCP_NULL);
    T_EQ_INT((int)cb_mcp_kind_of(cb_mcp_get(d, "b")), CB_MCP_BOOLEAN);
    T_EQ_INT((int)cb_mcp_kind_of(cb_mcp_get(d, "arr")), CB_MCP_ARRAY);
    T_EQ_INT((int)cb_mcp_kind_of(cb_mcp_get(d, "o")), CB_MCP_OBJECT);
    T_EQ_INT((int)cb_mcp_kind_of(cb_mcp_get(d, "missing")), 0);
}

static void i64_is_exact(void) {
    cb_mcp_val d = V(DOC);
    int64_t v = 7;
    T_EQ_INT(cb_mcp_arg_i64(d, "i", &v), CB_OK);
    T_CHECK(v == 1);
    T_EQ_INT(cb_mcp_arg_i64(d, "neg", &v), CB_OK);
    T_CHECK(v == -1);
    T_EQ_INT(cb_mcp_arg_i64(d, "min", &v), CB_OK);
    T_CHECK(v == INT64_MIN);
    T_EQ_INT(cb_mcp_arg_i64(d, "max", &v), CB_OK);
    T_CHECK(v == INT64_MAX);
    v = 7;
    T_EQ_INT(cb_mcp_arg_i64(d, "f", &v), CB_E_INVALID);     // 1.0
    T_EQ_INT(cb_mcp_arg_i64(d, "e", &v), CB_E_INVALID);     // 1e3
    T_EQ_INT(cb_mcp_arg_i64(d, "big", &v), CB_E_INVALID);   // 2^63
    T_EQ_INT(cb_mcp_arg_i64(d, "n", &v), CB_E_NULL);
    T_EQ_INT(cb_mcp_arg_i64(d, "s", &v), CB_E_INVALID);
    T_EQ_INT(cb_mcp_arg_i64(d, "nope", &v), CB_E_NOT_FOUND);
    T_CHECK(v == 7);
    T_EQ_INT((int)cb_mcp_kind_of(cb_mcp_get(d, "i")), CB_MCP_INTEGER);
    T_EQ_INT((int)cb_mcp_kind_of(cb_mcp_get(d, "neg")), CB_MCP_INTEGER);
    T_EQ_INT((int)cb_mcp_kind_of(cb_mcp_get(d, "f")), CB_MCP_NUMBER);
    T_EQ_INT((int)cb_mcp_kind_of(cb_mcp_get(d, "e")), CB_MCP_NUMBER);
    T_EQ_INT((int)cb_mcp_kind_of(cb_mcp_get(d, "big")), CB_MCP_NUMBER);

    double f = 0;
    T_EQ_INT(cb_mcp_arg_f64(d, "f", &f), CB_OK);
    T_CHECK(f == 1.0);
    T_EQ_INT(cb_mcp_arg_f64(d, "e", &f), CB_OK);
    T_CHECK(f == 1000.0);
    T_EQ_INT(cb_mcp_arg_f64(d, "i", &f), CB_OK);   // an integer is a number
    T_CHECK(f == 1.0);
    T_EQ_INT(cb_mcp_arg_f64(d, "frac", &f), CB_OK);
    T_CHECK(f == -2.5);
    T_EQ_INT(cb_mcp_arg_f64(d, "big", &f), CB_OK);
    T_CHECK(f == 9223372036854775808.0);
    T_EQ_INT(cb_mcp_arg_f64(d, "tiny", &f), CB_OK);   // below the range: the nearest double, 0
    T_CHECK(f == 0.0);
    f = 5;
    T_EQ_INT(cb_mcp_arg_f64(d, "huge", &f), CB_E_INVALID);   // past it
    T_EQ_INT(cb_mcp_arg_f64(d, "n", &f), CB_E_NULL);
    T_EQ_INT(cb_mcp_arg_f64(d, "s", &f), CB_E_INVALID);
    T_EQ_INT(cb_mcp_arg_f64(d, "nope", &f), CB_E_NOT_FOUND);
    T_CHECK(f == 5);
}

static void iteration_walks_nested_values(void) {
    cb_mcp_val d = V(DOC);
    cb_mcp_val arr = cb_mcp_get(d, "arr");
    T_EQ_INT(cb_mcp_len(arr), 5);
    unsigned kinds[5] = { 0 };
    int i = 0;
    cb_mcp_val el, inner = { 0 };
    for (cb_mcp_iter it = cb_mcp_iter_of(arr); cb_mcp_next(&it, &el); i++) {
        T_CHECK(it.err == CB_OK);
        if (i < 5) kinds[i] = cb_mcp_kind_of(el);
        if (i == 1) inner = el;
    }
    T_EQ_INT(i, 5);
    T_EQ_INT((int)kinds[0], CB_MCP_INTEGER);
    T_EQ_INT((int)kinds[1], CB_MCP_OBJECT);
    T_EQ_INT((int)kinds[2], CB_MCP_STRING);
    T_EQ_INT((int)kinds[3], CB_MCP_ARRAY);
    T_EQ_INT((int)kinds[4], CB_MCP_NULL);
    // The object inside, and the array inside it.
    cb_mcp_val x = cb_mcp_get(inner, "x");
    T_EQ_INT(cb_mcp_len(x), 2);
    int64_t sum = 0, v;
    for (cb_mcp_iter it = cb_mcp_iter_of(x); cb_mcp_next(&it, &el);)
        if (cb_mcp_i64(el, &v) == CB_OK) sum += v;
    T_CHECK(sum == 5);
    T_EQ_INT(cb_mcp_len(cb_mcp_get(d, "empty")), 0);
    cb_mcp_iter e = cb_mcp_iter_of(cb_mcp_get(d, "empty"));
    T_CHECK(!cb_mcp_next(&e, &el));
    // Nothing to walk: the value's own code.
    T_EQ_INT(cb_mcp_iter_of(cb_mcp_get(d, "nope")).err, CB_E_NOT_FOUND);
    T_EQ_INT(cb_mcp_iter_of(cb_mcp_get(d, "n")).err, CB_E_NULL);
    T_EQ_INT(cb_mcp_iter_of(cb_mcp_get(d, "o")).err, CB_E_INVALID);
    cb_mcp_iter none = cb_mcp_iter_of(cb_mcp_get(d, "s"));
    T_CHECK(!cb_mcp_next(&none, &el));
    T_EQ_INT(cb_mcp_len(cb_mcp_get(d, "n")), CB_E_NULL);
    T_EQ_INT(cb_mcp_len(cb_mcp_get(d, "nope")), CB_E_NOT_FOUND);
    T_EQ_INT(cb_mcp_len(cb_mcp_get(d, "b")), CB_E_INVALID);
}

// ---- the strict edge parse ------------------------------------------------------------------------------

static cb_js_mcp_kind kind_of_body(const char *body, size_t n) {
    cb_js_mcp_msg m;
    T_EQ_INT(cb_js_mcp_parse(body, n, &m), CB_OK);
    return m.kind;
}
#define KIND(lit) kind_of_body(lit, sizeof lit - 1)

// {"jsonrpc":"2.0","id":1,"method":"ping","params":<v>}
static cb_js_mcp_kind ping_with(const char *params) {
    char b[600];
    snprintf(b, sizeof b, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":%s}", params);
    return kind_of_body(b, strlen(b));
}

// A body nested `depth` containers deep, the top object counted.
static cb_js_mcp_kind nested(int depth) {
    char b[600] = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":";
    for (int i = 1; i < depth; i++) strcat(b, "[");
    for (int i = 1; i < depth; i++) strcat(b, "]");
    strcat(b, "}");
    return kind_of_body(b, strlen(b));
}

static void edge_refuses_what_is_not_strict_json(void) {
    T_EQ_INT(KIND("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}"), CB_JS_MCP_REQUEST);
    T_EQ_INT(ping_with("\"caf\xc3\xa9 \\ud83d\\ude00\""), CB_JS_MCP_REQUEST);    // UTF-8, and a surrogate pair
    T_EQ_INT(ping_with("\"\xc3\x28\""), CB_JS_MCP_BAD_JSON);                     // a cut sequence
    T_EQ_INT(ping_with("\"\xc0\xaf\""), CB_JS_MCP_BAD_JSON);                     // overlong
    T_EQ_INT(ping_with("\"\xed\xa0\x80\""), CB_JS_MCP_BAD_JSON);                 // a surrogate's code point, raw
    T_EQ_INT(ping_with("\"\xf4\x90\x80\x80\""), CB_JS_MCP_BAD_JSON);             // past U+10FFFF
    T_EQ_INT(ping_with("\"\xff\""), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(ping_with("\"\xe0\x80\x80\""), CB_JS_MCP_BAD_JSON);               // overlong, three bytes
    T_EQ_INT(ping_with("\"\xe0\x9f\xbf\""), CB_JS_MCP_BAD_JSON);               // the last overlong one
    T_EQ_INT(ping_with("\"\xe0\xa0\x80\""), CB_JS_MCP_REQUEST);                // U+0800, the first three-byte one
    T_EQ_INT(ping_with("\"\xf0\x8f\xbf\xbf\""), CB_JS_MCP_BAD_JSON);           // overlong, four bytes
    T_EQ_INT(ping_with("\"\xf0\x90\x80\x80\""), CB_JS_MCP_REQUEST);           // U+10000, the first four-byte one
    T_EQ_INT(ping_with("\"\xf5\x80\x80\x80\""), CB_JS_MCP_BAD_JSON);           // a lead past U+10FFFF
    T_EQ_INT(ping_with("\"\xf8\""), CB_JS_MCP_BAD_JSON);                         // a five-byte lead
    T_EQ_INT(ping_with("\"\xf8\x88\x80\x80\""), CB_JS_MCP_BAD_JSON);           // and with its continuation bytes
    T_EQ_INT(ping_with("\"\\ud800\""), CB_JS_MCP_BAD_JSON);                      // a lone high surrogate
    T_EQ_INT(ping_with("\"\\ud800x\""), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(ping_with("\"\\udc00\""), CB_JS_MCP_BAD_JSON);                      // a lone low one
    T_EQ_INT(ping_with("\"\\udc00\\ud800\""), CB_JS_MCP_BAD_JSON);               // misordered
    T_EQ_INT(ping_with("\"\\ud800\\u0041\""), CB_JS_MCP_BAD_JSON);               // a high one, then no low one
    T_EQ_INT(ping_with("\"a\tb\""), CB_JS_MCP_BAD_JSON);                          // a raw control byte
    T_EQ_INT(ping_with("\"\\x\""), CB_JS_MCP_BAD_JSON);                           // an unknown escape
    T_EQ_INT(ping_with("\"\\u12g4\""), CB_JS_MCP_BAD_JSON);
    // A key twice in one object, at any depth, spelled the same or escaped.
    T_EQ_INT(ping_with("{\"a\":1,\"b\":2}"), CB_JS_MCP_REQUEST);
    T_EQ_INT(ping_with("{\"a\":1,\"a\":2}"), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(ping_with("{\"a\":1,\"b\":{\"c\":1,\"c\":1}}"), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(ping_with("[{\"k\":1},{\"k\":2}]"), CB_JS_MCP_REQUEST);             // the same key in two objects
    T_EQ_INT(ping_with("{\"k\":{\"k\":{\"k\":1}}}"), CB_JS_MCP_REQUEST);
    T_EQ_INT(ping_with("{\"a\":1,\"\\u0061\":2}"), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(ping_with("{\"z\":1,\"y\":2,\"x\":3,\"w\":4,\"y\":5}"), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(ping_with("{\"ab\":1,\"a\":2,\"abc\":3}"), CB_JS_MCP_REQUEST);      // a prefix is another key
    T_EQ_INT(KIND("{\"jsonrpc\":\"2.0\",\"id\":1,\"id\":2,\"method\":\"ping\"}"), CB_JS_MCP_BAD_JSON);
    // Depth: the top object is 1; 16 is taken, 17 is not.
    T_EQ_INT(nested(16), CB_JS_MCP_REQUEST);
    T_EQ_INT(nested(17), CB_JS_MCP_BAD_JSON);
    // Grammar, and anything after the value.
    T_EQ_INT(KIND("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"} x"), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(KIND("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}{}"), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(KIND(" {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"} \r\n"), CB_JS_MCP_REQUEST);
    T_EQ_INT(ping_with("[1,]"), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(ping_with("{\"a\":1,}"), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(ping_with("01"), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(ping_with("1."), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(ping_with("-"), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(ping_with("1e"), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(ping_with("-0.5e+3"), CB_JS_MCP_REQUEST);
    T_EQ_INT(ping_with("tru"), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(ping_with("nul"), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(KIND(""), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(KIND("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\""), CB_JS_MCP_BAD_JSON);
    T_EQ_INT(kind_of_body("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"pi\0g\"}", 36), CB_JS_MCP_BAD_JSON);   // a raw NUL
    T_EQ_INT(cb_js_mcp_strict("\"x\"", 3), CB_OK);
    T_EQ_INT(cb_js_mcp_strict(NULL, 0), CB_E_INVALID);
}

static void edge_refuses_what_is_not_one_message(void) {
    T_EQ_INT(KIND("[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}]"), CB_JS_MCP_BAD_RPC);   // a batch
    T_EQ_INT(KIND("\"ping\""), CB_JS_MCP_BAD_RPC);
    T_EQ_INT(KIND("{\"id\":1,\"method\":\"ping\"}"), CB_JS_MCP_BAD_RPC);                         // no jsonrpc
    T_EQ_INT(KIND("{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"ping\"}"), CB_JS_MCP_BAD_RPC);
    T_EQ_INT(KIND("{\"jsonrpc\":2.0,\"id\":1,\"method\":\"ping\"}"), CB_JS_MCP_BAD_RPC);
    T_EQ_INT(KIND("{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}"), CB_JS_MCP_BAD_RPC);
    T_EQ_INT(KIND("{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"ping\"}"), CB_JS_MCP_BAD_RPC);
    T_EQ_INT(KIND("{\"jsonrpc\":\"2.0\",\"id\":true,\"method\":\"ping\"}"), CB_JS_MCP_BAD_RPC);
    T_EQ_INT(KIND("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":7}"), CB_JS_MCP_BAD_RPC);
    T_EQ_INT(KIND("{\"jsonrpc\":\"2.0\",\"id\":1}"), CB_JS_MCP_BAD_RPC);                          // neither
    T_EQ_INT(KIND("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"), CB_JS_MCP_NOTIFICATION);
    T_EQ_INT(KIND("{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{}}"), CB_JS_MCP_RESPONSE);
    T_EQ_INT(KIND("{\"jsonrpc\":\"2.0\",\"id\":5,\"error\":{\"code\":1,\"message\":\"x\"}}"), CB_JS_MCP_RESPONSE);
    // What a request carries: the id's bytes as sent, the method unescaped, the params.
    cb_js_mcp_msg m;
    static const char B[] = "{\"params\":{\"a\":1},\"method\":\"tools\\/list\",\"id\":\"q\\\"1\",\"jsonrpc\":\"2.0\"}";
    T_EQ_INT(cb_js_mcp_parse(B, sizeof B - 1, &m), CB_OK);
    T_EQ_INT(m.kind, CB_JS_MCP_REQUEST);
    T_EQ_MEM(m.id.p, m.id.n, "\"q\\\"1\"", 6);
    T_EQ_STR(m.method, "tools/list");
    T_EQ_MEM(m.params.p, m.params.n, "{\"a\":1}", 7);
    // A method too long for any this server knows is none of them.
    char lm[200];
    snprintf(lm, sizeof lm, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"%0*d\"}", CB_MCP_METHOD_MAX + 1, 0);
    T_EQ_INT(cb_js_mcp_parse(lm, strlen(lm), &m), CB_OK);
    T_EQ_INT(m.kind, CB_JS_MCP_REQUEST);
    T_EQ_STR(m.method, "");
}

// ---- the app, the route and one request -----------------------------------------------------------------

static cb_config g_cfg;
static cb_ctx g_ctx;
static cb_app g_app;

typedef enum { M_TEXT, M_FAIL, M_BAD_ARGS, M_RC, M_LARGE, M_STRUCT, M_MISUSE, M_ECHO, M_BAD_ARGS_UTF8 } fn_mode;
static fn_mode g_mode;
static char g_trace[256];
static char g_before_mode;   // 0 none, 'f' fail, 'b' bad args, 't' a preamble
static const char *g_before_tool;
static char g_before_user[64];

static int t_probe(cb_ctx *ctx, const cb_user *who, cb_mcp_val args, cb_mcp_result *out) {
    strcat(g_trace, "fn,");
    char text[64];
    switch (g_mode) {
    case M_TEXT:
        cb_mcp_text(out, "one", 3);
        cb_mcp_textf(out, " and %d", 2);
        cb_mcp_text(out, "two\n\"quoted\"", 12);
        return CB_OK;
    case M_FAIL:
        cb_mcp_fail(out, "it did not work");
        return CB_OK;
    case M_BAD_ARGS:
        cb_mcp_bad_args(out, "text and n disagree");
        return CB_OK;
    case M_BAD_ARGS_UTF8:
        cb_mcp_bad_args(out, "bad \xff byte");
        return CB_OK;
    case M_RC:
        cb_mcp_text(out, "secret partial output", 21);
        return CB_E_IO;
    case M_LARGE: {
        static char chunk[1 << 20];
        memset(chunk, 'a', sizeof chunk);
        for (int i = 0; i < 9; i++) cb_mcp_text(out, chunk, sizeof chunk);
        return CB_OK;
    }
    case M_STRUCT:
        cb_mcp_textf(out, "see structuredContent");
        cb_mcp_kstr(out, "who", who->username, strlen(who->username));
        cb_mcp_ki64(out, "n", -42);
        cb_mcp_kf64(out, "tenth", 0.1);
        cb_mcp_kf64(out, "third", 1.0 / 3.0);
        cb_mcp_kf64(out, "big", 1e300);
        cb_mcp_kf64(out, "nan", NAN);
        cb_mcp_kf64(out, "inf", -INFINITY);
        cb_mcp_kbool(out, "ok", true);
        cb_mcp_knull(out, "none");
        cb_mcp_arr(out, "list");
        cb_mcp_ki64(out, NULL, 1);
        cb_mcp_obj(out, NULL);
        cb_mcp_kstr(out, "k", "v\"", 2);
        cb_mcp_end(out);
        cb_mcp_arr(out, NULL);
        cb_mcp_end(out);
        cb_mcp_end(out);
        cb_mcp_obj(out, "open");
        cb_mcp_kbool(out, "left", false);   // left open: closed for it
        return CB_OK;
    case M_MISUSE:
        cb_mcp_arr(out, "list");
        cb_mcp_ki64(out, "key-in-array", 1);
        return CB_OK;
    case M_ECHO:
        if (cb_mcp_arg_str(args, "text", text, sizeof text, NULL) != CB_OK) return CB_E_INVALID;
        cb_mcp_text(out, text, strlen(text));
        return CB_OK;
    }
    return CB_OK;
}

static int t_other(cb_ctx *ctx, const cb_user *who, cb_mcp_val args, cb_mcp_result *out) {
    strcat(g_trace, "other,");
    cb_mcp_textf(out, "other");
    return CB_OK;
}

static void t_before(cb_ctx *ctx, const struct cb_user *who, const struct cb_mcp_tool *tool, struct cb_mcp_result *out) {
    strcat(g_trace, "before,");
    g_before_tool = tool->name;
    cb_strlcpy(g_before_user, who->username, sizeof g_before_user);
    if (g_before_mode == 'f') cb_mcp_fail(out, "over your limit");
    if (g_before_mode == 'b') cb_mcp_bad_args(out, "not today");
    if (g_before_mode == 't') cb_mcp_textf(out, "note: ");
}

static const char *const COLOURS[] = { "red", "green", NULL };
static const cb_mcp_param TAG = { .kinds = CB_MCP_STRING, .max_len = 4 };
static const cb_mcp_param OPTS[] = {
    { .name = "depth", .kinds = CB_MCP_INTEGER, .required = true },
    { .name = "note", .kinds = CB_MCP_STRING | CB_MCP_NULL },
};
static const cb_mcp_param LOOSE[] = { { .name = "a", .kinds = CB_MCP_STRING } };
static const cb_mcp_param PROBE[] = {
    { .name = "text", .kinds = CB_MCP_STRING, .required = true, .max_len = 10 },
    { .name = "n", .kinds = CB_MCP_INTEGER | CB_MCP_NULL },
    { .name = "ratio", .kinds = CB_MCP_NUMBER },
    { .name = "count", .kinds = CB_MCP_INTEGER },
    { .name = "flag", .kinds = CB_MCP_BOOLEAN },
    { .name = "colour", .kinds = CB_MCP_STRING | CB_MCP_NULL, .enum_values = COLOURS },
    { .name = "tags", .kinds = CB_MCP_ARRAY, .items = &TAG, .max_len = 3 },
    { .name = "opts", .kinds = CB_MCP_OBJECT, .props = OPTS, .n_props = 2, .strict = true },
    { .name = "loose", .kinds = CB_MCP_OBJECT, .props = LOOSE, .n_props = 1 },
    { .name = "any", .kinds = CB_MCP_STRING | CB_MCP_INTEGER | CB_MCP_BOOLEAN | CB_MCP_OBJECT | CB_MCP_ARRAY },
};
static cb_mcp_tool g_tools[] = {
    { .name = "probe", .title = "Probe", .description = "Tests the module.", .params = PROBE,
      .n_params = (int)(sizeof PROBE / sizeof PROBE[0]), .flags = CB_MCP_IDEMPOTENT, .fn = t_probe },
    { .name = "other", .description = "Another.", .flags = CB_MCP_READ_ONLY | CB_MCP_DESTRUCTIVE, .fn = t_other },
};

static int64_t g_now;
static int64_t fake_now(void) { return g_now; }

// The first 33 bytes of a PNG: its signature and IHDR, 258 by 258 (two bytes of each number count).
static const char ICON[] = "\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\x01\x02\0\0\x01\x02\x08\x06\0\0\0\0\0\0";
static const unsigned long ICON_LEN = 33;

static void app_init(void) {
    memset(&g_app, 0, sizeof g_app);
    g_app.name = "unit-mcp";
    g_app.account_domain = "accounts.example";
    g_app.oauth_server = true;   // and no account routes, whose sign-in route is a slow one
    g_app.mcp_tools = g_tools;
    g_app.n_mcp_tools = 2;
}

static void boot(const char *path, const char *origins) {
    memset(&g_cfg, 0, sizeof g_cfg);
    strcpy(g_cfg.jwt_secret, "unit-mcp-secret-with-enough-bytes-in-it");
    cb_strlcpy(g_cfg.allowed_origins, origins, sizeof g_cfg.allowed_origins);
    cb_strlcpy(g_cfg.public_url, "https://api.example/", sizeof g_cfg.public_url);
    cb_config_public_origin_set(&g_cfg);   // as cb_config_load does
    cb_strlcpy(g_cfg.oauth_resource_path, path, sizeof g_cfg.oauth_resource_path);
    cb_strlcpy(g_cfg.oauth_scopes, "mcp", sizeof g_cfg.oauth_scopes);
    g_cfg.jwt_ttl_s = 3600;
    memset(&g_ctx, 0, sizeof g_ctx);
    g_ctx.cfg = &g_cfg;
    g_ctx.prov = &cb_provider_local;
    g_ctx.app = &g_app;
    g_ctx.store = auth_fakestore_new();
    T_EQ_INT(cb_auth_new(&g_ctx, &g_ctx.auth), CB_OK);
    g_ctx.router = cb_router_new();
    char err[256] = "";
    T_EQ_INT(cb_mcp_check(&g_app, err, sizeof err), CB_OK);
    T_EQ_INT(cb_routes_register(&g_ctx), CB_OK);
    cb_limits_reset();
    cb_limits_configure(&g_cfg);
    g_now = 1800000000000LL;
    cb_auth_now = fake_now;
    g_mode = M_TEXT;
    g_trace[0] = 0;
    g_before_mode = 0;
}

static void setup(void) {
    app_init();
    boot("/mcp", "https://good.example");
}

static void teardown(void) {
    cb_auth_now = cb_now_ms;
    cb_router_free(g_ctx.router);
    cb_auth_free(g_ctx.auth);
    auth_fakestore_free(g_ctx.store);
    memset(&g_ctx, 0, sizeof g_ctx);
}

#define RESOURCE "https://api.example/mcp"
static char g_token[CB_JWT_MAX];

static void sign_in(void) {
    cb_session fp, s;
    cb_user_row row;
    T_EQ_INT(cb_auth_signup(g_ctx.auth, "mcp@accounts.example", "secret-11", "MCPER", &fp), CB_OK);
    T_EQ_INT(cb_auth_user_row(g_ctx.auth, fp.user.id, &row), CB_OK);
    T_EQ_INT(cb_auth_oauth_begin(g_ctx.auth, &row, "c_AAAAAAAAAAAAAAAAAAAAAA", RESOURCE, "mcp", &s), CB_OK);
    cb_strlcpy(g_token, s.access_token, sizeof g_token);
}

typedef struct {
    int    status;
    char  *body;
    size_t len;
    char   headers[2048];
} answer;
static answer g_a;

typedef struct {
    const char *method, *path, *bearer, *origin, *version, *body;
    size_t      body_len;
} rq;

static int send_rq(rq q) {
    cb_http_req r;
    memset(&r, 0, sizeof r);
    cb_strlcpy(r.method, q.method ? q.method : "POST", sizeof r.method);
    r.path = q.path ? q.path : "/mcp";
    r.query = "";
    r.minor = 1;
    char authz[CB_JWT_MAX + 16];
    if (q.bearer) {
        snprintf(authz, sizeof authz, "Bearer %s", q.bearer);
        r.headers[r.n_headers++] = (cb_http_header){ "Authorization", authz };
    }
    r.headers[r.n_headers++] = (cb_http_header){ "Content-Type", "application/json" };
    if (q.origin) r.headers[r.n_headers++] = (cb_http_header){ "Origin", q.origin };
    if (q.version) r.headers[r.n_headers++] = (cb_http_header){ "MCP-Protocol-Version", q.version };
    r.body = (const uint8_t *)q.body;
    r.body_len = q.body ? (q.body_len ? q.body_len : strlen(q.body)) : 0;
    cb_http_res res;
    cb_res_init(&res);
    cb_handle(&g_ctx, &r, &res);
    free(g_a.body);
    memset(&g_a, 0, sizeof g_a);
    g_a.status = res.status;
    cb_strlcpy(g_a.headers, cb_buf_cstr(&res.headers), sizeof g_a.headers);
    g_a.len = res.body.len;
    g_a.body = malloc(g_a.len + 1);
    memcpy(g_a.body, res.body.p ? (const char *)res.body.p : "", g_a.len);
    g_a.body[g_a.len] = 0;
    cb_res_free(&res);
    return g_a.status;
}

// A POST of `body` with the token.
static int post(const char *body) { return send_rq((rq){ .bearer = g_token, .body = body }); }

static bool has_header(const char *name, const char *value) {
    char line[300];
    snprintf(line, sizeof line, "%s: %s\r\n", name, value);
    const char *p = g_a.headers;
    while ((p = strstr(p, line)) != NULL) {
        if (p == g_a.headers || p[-1] == '\n') return true;
        p += strlen(line);
    }
    return false;
}
static bool json_answer(void) { return has_header("Content-Type", "application/json") && has_header("Cache-Control", "no-store"); }

static bool body_is(const char *want) {
    bool ok = strcmp(g_a.body, want) == 0;
    if (!ok) fprintf(stderr, "  body: %s\n  want: %s\n", g_a.body, want);
    return ok;
}
static int64_t err_code(void) {
    int64_t c = 0;
    cb_json_get_i64(g_a.body, g_a.len, "error.code", &c);
    return c;
}
static const char *err_message(char *out, size_t cap) {
    out[0] = 0;
    cb_json_get_str(g_a.body, g_a.len, "error.message", out, cap);
    return out;
}

// tools/call of `tool` with `args` (raw JSON, or NULL for none).
static int call(const char *tool, const char *args) {
    char b[4096];
    if (args) snprintf(b, sizeof b, "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":\"%s\",\"arguments\":%s}}", tool, args);
    else snprintf(b, sizeof b, "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":\"%s\"}}", tool);
    return post(b);
}

// The -32602 message of a probe call with `args`, or "" when it was not one.
static const char *refusal_of(const char *args, char *out, size_t cap) {
    call("probe", args);
    if (g_a.status != 200 || err_code() != CB_MCP_ERR_PARAMS) {
        fprintf(stderr, "  not a -32602: %d %s\n", g_a.status, g_a.body);
        out[0] = 0;
        return out;
    }
    return err_message(out, cap);
}

static bool accepted(const char *args) {
    g_trace[0] = 0;
    call("probe", args);
    bool ok = g_a.status == 200 && strstr(g_trace, "fn,") != NULL && cb_json_find(g_a.body, g_a.len, "result", NULL) == CB_JSON_OBJ;
    if (!ok) fprintf(stderr, "  refused %s: %s\n", args, g_a.body);
    return ok;
}

// ---- validation ---------------------------------------------------------------------------------------------

static void validation_holds_the_table(void) {
    setup();
    sign_in();
    char m[256];
    // required, absent arguments included
    T_EQ_STR(refusal_of("{}", m, sizeof m), "argument text: is required");
    call("probe", NULL);
    T_EQ_INT((int)err_code(), CB_MCP_ERR_PARAMS);
    T_EQ_STR(err_message(m, sizeof m), "argument text: is required");
    T_CHECK(strstr(g_trace, "fn,") == NULL);
    T_EQ_STR(refusal_of("{\"text\":null}", m, sizeof m), "argument text: must be string");
    T_EQ_STR(refusal_of("{\"text\":5}", m, sizeof m), "argument text: must be string");
    T_EQ_STR(refusal_of("[]", m, sizeof m), "params.arguments must be an object");
    T_EQ_STR(refusal_of("null", m, sizeof m), "params.arguments must be an object");
    // max_len in bytes: 10 taken, 11 not; five e-acutes are 10 bytes, six are 12.
    T_CHECK(accepted("{\"text\":\"0123456789\"}"));
    T_EQ_STR(refusal_of("{\"text\":\"0123456789a\"}", m, sizeof m), "argument text: is longer than 10 bytes");
    T_CHECK(accepted("{\"text\":\"\\u00e9\\u00e9\\u00e9\\u00e9\\u00e9\"}"));
    T_EQ_STR(refusal_of("{\"text\":\"\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\"}", m, sizeof m), "argument text: is longer than 10 bytes");
    T_EQ_STR(refusal_of("{\"text\":\"a\\u0000b\"}", m, sizeof m), "argument text: holds a NUL character");
    // a multi-kind mask, and a nullable one
    T_CHECK(accepted("{\"text\":\"t\",\"n\":3}"));
    T_CHECK(accepted("{\"text\":\"t\",\"n\":null}"));
    T_EQ_STR(refusal_of("{\"text\":\"t\",\"n\":\"3\"}", m, sizeof m), "argument n: must be integer or null");
    T_EQ_STR(refusal_of("{\"text\":\"t\",\"n\":3.5}", m, sizeof m), "argument n: must be integer or null");
    T_CHECK(accepted("{\"text\":\"t\",\"ratio\":2}"));   // an integer is a number
    T_CHECK(accepted("{\"text\":\"t\",\"ratio\":2.5e-1}"));
    T_EQ_STR(refusal_of("{\"text\":\"t\",\"ratio\":null}", m, sizeof m), "argument ratio: must be number");
    T_EQ_STR(refusal_of("{\"text\":\"t\",\"count\":1.5}", m, sizeof m), "argument count: must be integer");   // never the reverse
    T_EQ_STR(refusal_of("{\"text\":\"t\",\"flag\":0}", m, sizeof m), "argument flag: must be boolean");
    T_CHECK(accepted("{\"text\":\"t\",\"any\":{\"x\":1}}"));
    T_EQ_STR(refusal_of("{\"text\":\"t\",\"any\":null}", m, sizeof m), "argument any: must be string or integer or boolean or object or array");
    // enum (strings alone; null where the mask allows it)
    T_CHECK(accepted("{\"text\":\"t\",\"colour\":\"green\"}"));
    T_CHECK(accepted("{\"text\":\"t\",\"colour\":null}"));
    T_EQ_STR(refusal_of("{\"text\":\"t\",\"colour\":\"blue\"}", m, sizeof m), "argument colour: is not one of the allowed values");
    T_EQ_STR(refusal_of("{\"text\":\"t\",\"colour\":\"gree\"}", m, sizeof m), "argument colour: is not one of the allowed values");
    T_EQ_STR(refusal_of("{\"text\":\"t\",\"colour\":\"greenish\"}", m, sizeof m), "argument colour: is not one of the allowed values");
    // an array: its items' count and each item, by its index
    T_CHECK(accepted("{\"text\":\"t\",\"tags\":[\"a\",\"bb\",\"cccc\"]}"));
    T_EQ_STR(refusal_of("{\"text\":\"t\",\"tags\":[\"a\",\"b\",\"c\",\"d\"]}", m, sizeof m), "argument tags: has more than 3 items");
    T_EQ_STR(refusal_of("{\"text\":\"t\",\"tags\":[\"a\",7]}", m, sizeof m), "argument tags[1]: must be string");
    T_EQ_STR(refusal_of("{\"text\":\"t\",\"tags\":[\"a\",\"bb\",\"ccccc\"]}", m, sizeof m), "argument tags[2]: is longer than 4 bytes");
    // objects: a strict one refuses an unknown member, a tolerated one ignores it; nested paths
    T_CHECK(accepted("{\"text\":\"t\",\"opts\":{\"depth\":2,\"note\":null}}"));
    T_EQ_STR(refusal_of("{\"text\":\"t\",\"opts\":{\"depth\":2,\"zz\":1}}", m, sizeof m), "argument opts: has an unknown member \"zz\"");
    T_EQ_STR(refusal_of("{\"text\":\"t\",\"opts\":{\"note\":\"x\"}}", m, sizeof m), "argument opts.depth: is required");
    T_EQ_STR(refusal_of("{\"text\":\"t\",\"opts\":{\"depth\":\"2\"}}", m, sizeof m), "argument opts.depth: must be integer");
    T_CHECK(accepted("{\"text\":\"t\",\"loose\":{\"a\":\"x\",\"zz\":1}}"));
    T_EQ_STR(refusal_of("{\"text\":\"t\",\"loose\":{\"a\":1}}", m, sizeof m), "argument loose.a: must be string");
    // the arguments object itself tolerates members the table does not name
    T_CHECK(accepted("{\"text\":\"t\",\"extra\":[1,2]}"));
    // the tool itself
    call("nope", "{}");
    T_EQ_INT((int)err_code(), CB_MCP_ERR_PARAMS);
    T_EQ_STR(err_message(m, sizeof m), "unknown tool");
    post("{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"arguments\":{}}}");
    T_EQ_INT((int)err_code(), CB_MCP_ERR_PARAMS);
    post("{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\"}");
    T_EQ_INT((int)err_code(), CB_MCP_ERR_PARAMS);
    T_CHECK(strstr(g_a.body, "\"id\":9") != NULL);
    teardown();
}

// ---- the schema, and tools/list ------------------------------------------------------------------------

static const char *const SHADES[] = { "light", "dark", NULL };
static const cb_mcp_param WORD = { .kinds = CB_MCP_STRING, .max_len = 8 };
static const cb_mcp_param PAINT_OPTS[] = {
    { .name = "depth", .kinds = CB_MCP_INTEGER, .required = true },
    { .name = "note", .kinds = CB_MCP_STRING | CB_MCP_NULL, .description = "Say \"why\"." },
};
static const cb_mcp_param PAINT[] = {
    { .name = "colour", .kinds = CB_MCP_STRING, .description = "The colour.", .required = true, .enum_values = COLOURS },
    { .name = "coats", .kinds = CB_MCP_INTEGER | CB_MCP_NULL, .description = "1 when null" },
    { .name = "tags", .kinds = CB_MCP_ARRAY, .items = &WORD, .max_len = 3 },
    { .name = "opts", .kinds = CB_MCP_OBJECT, .props = PAINT_OPTS, .n_props = 2, .strict = true, .required = true },
    { .name = "ratio", .kinds = CB_MCP_NUMBER },
    { .name = "shade", .kinds = CB_MCP_STRING | CB_MCP_NULL, .enum_values = SHADES },
    { .name = "bag", .kinds = CB_MCP_OBJECT | CB_MCP_ARRAY | CB_MCP_BOOLEAN },
    { .name = "loose", .kinds = CB_MCP_OBJECT, .props = LOOSE, .n_props = 1 },
};

// The one table of kind names: each kind by itself, nothing for none or for several.
static void the_kind_names_are_one_table(void) {
    static const struct { unsigned kind; const char *name; } T[] = {
        { CB_MCP_STRING, "string" }, { CB_MCP_INTEGER, "integer" }, { CB_MCP_NUMBER, "number" }, { CB_MCP_BOOLEAN, "boolean" },
        { CB_MCP_OBJECT, "object" }, { CB_MCP_ARRAY, "array" }, { CB_MCP_NULL, "null" },
    };
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) T_EQ_STR(cb_js_mcp_kind_name(T[i].kind), T[i].name);
    T_CHECK(cb_js_mcp_kind_name(0) == NULL);
    T_CHECK(cb_js_mcp_kind_name(CB_MCP_STRING | CB_MCP_NULL) == NULL);
    T_CHECK(cb_js_mcp_kind_name(0x80) == NULL);
}

// A strict object's unknown member is named in the refusal, cut to 64 bytes at a whole character: the
// reply is still valid JSON, which a byte cut inside a character would not be.
static void an_unknown_member_is_cut_on_a_character(void) {
    setup();
    sign_in();
    static const struct {
        const char *tail;   // follows the 'a' bytes of the key
        int         as;     // how many 'a' bytes
        int         kept;   // how many 'a' bytes the refusal names, and then tail if whole
        bool        whole;  // the character fits within 64 bytes
    } CASES[] = {
        { "\xc3\xa9", 63, 63, false },        // 2 bytes at 63..64: byte 64 is cut off
        { "\xc3\xa9", 62, 62, true },         // ends at byte 63: kept
        { "\xe2\x82\xac", 62, 62, false },   // 3 bytes at 62..64
        { "\xf0\x9f\x98\x80", 61, 61, false },   // 4 bytes at 61..64
        { "\xf0\x9f\x98\x80", 60, 60, true },
        { "\xf0\x9f\x98\x80", 70, 64, false },   // all 'a': plainly cut at 64
    };
    for (size_t i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        char key[200], args[400], want[200], m[256];
        memset(key, 'a', (size_t)CASES[i].as);
        strcpy(key + CASES[i].as, CASES[i].tail);
        snprintf(args, sizeof args, "{\"text\":\"t\",\"opts\":{\"depth\":1,\"%s\":1}}", key);
        memset(want, 0, sizeof want);
        snprintf(want, sizeof want, "argument opts: has an unknown member \"%.*s%s\"", CASES[i].kept, key, CASES[i].whole ? CASES[i].tail : "");
        T_EQ_STR(refusal_of(args, m, sizeof m), want);
        T_EQ_INT(cb_js_mcp_strict(g_a.body, g_a.len), CB_OK);
    }
    teardown();
}

static void input_schema_byte_for_byte(void) {
    cb_mcp_tool t = { .name = "paint", .params = PAINT, .n_params = 8, .fn = t_other };
    cb_buf b;
    cb_buf_init(&b);
    T_EQ_INT(cb_js_mcp_input_schema(&b, &t), CB_OK);
    T_EQ_STR(cb_buf_cstr(&b),
             "{\"type\":\"object\",\"properties\":{"
             "\"colour\":{\"type\":\"string\",\"description\":\"The colour.\",\"enum\":[\"red\",\"green\"]},"
             "\"coats\":{\"type\":[\"integer\",\"null\"],\"description\":\"1 when null\"},"
             "\"tags\":{\"type\":\"array\",\"maxItems\":3,\"items\":{\"type\":\"string\",\"maxLength\":8}},"
             "\"opts\":{\"type\":\"object\",\"properties\":{\"depth\":{\"type\":\"integer\"},"
             "\"note\":{\"type\":[\"string\",\"null\"],\"description\":\"Say \\\"why\\\".\"}},"
             "\"required\":[\"depth\"],\"additionalProperties\":false},"
             "\"ratio\":{\"type\":\"number\"},"
             "\"shade\":{\"type\":[\"string\",\"null\"],\"enum\":[\"light\",\"dark\",null]},"
             "\"bag\":{\"type\":[\"boolean\",\"object\",\"array\"]},"
             "\"loose\":{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"string\"}}}},"
             "\"required\":[\"colour\",\"opts\"]}");
    cb_buf_reset(&b);
    cb_mcp_tool none = { .name = "none", .fn = t_other };
    T_EQ_INT(cb_js_mcp_input_schema(&b, &none), CB_OK);
    T_EQ_STR(cb_buf_cstr(&b), "{\"type\":\"object\",\"properties\":{}}");
    cb_buf_free(&b);
}

// CB_MCP_STRICT: a tool's top-level arguments refuse a member the params do not name, as a param's
// .strict does inside it; a tool without the flag still ignores one.
static const cb_mcp_param KNOWN[] = { { .name = "known", .kinds = CB_MCP_INTEGER } };
static cb_mcp_tool g_strict_tools[] = {
    { .name = "tight", .description = "Strict.", .params = KNOWN, .n_params = 1, .flags = CB_MCP_STRICT, .fn = t_probe },
    { .name = "loose", .description = "Loose.", .params = KNOWN, .n_params = 1, .fn = t_probe },
};

static void a_strict_tool_refuses_an_unknown_argument(void) {
    app_init();
    g_app.mcp_tools = g_strict_tools;
    boot("/mcp", "https://good.example");
    sign_in();
    char m[256];
    g_trace[0] = 0;
    call("tight", "{\"known\":1,\"extra\":2}");
    T_EQ_INT(g_a.status, 200);
    T_EQ_INT((int)err_code(), CB_MCP_ERR_PARAMS);
    T_EQ_STR(err_message(m, sizeof m), "arguments: has an unknown member \"extra\"");
    T_CHECK(strstr(g_trace, "fn,") == NULL);
    g_trace[0] = 0;
    call("tight", "{\"known\":1}");
    T_CHECK(strstr(g_trace, "fn,") != NULL);
    T_EQ_INT(cb_json_find(g_a.body, g_a.len, "result", NULL), CB_JSON_OBJ);
    g_trace[0] = 0;
    call("loose", "{\"known\":1,\"extra\":2}");
    T_CHECK(strstr(g_trace, "fn,") != NULL);
    T_EQ_INT(cb_json_find(g_a.body, g_a.len, "result", NULL), CB_JSON_OBJ);
    post("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}");
    T_CHECK(strstr(g_a.body, "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"known\":{\"type\":\"integer\"}},"
                             "\"additionalProperties\":false}") != NULL);
    char *second = strstr(g_a.body, "\"name\":\"loose\"");
    T_CHECK(second != NULL && strstr(second, "additionalProperties") == NULL);
    teardown();
}

static void tools_list_keeps_the_table(void) {
    setup();
    sign_in();
    T_EQ_INT(post("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}"), 200);
    T_CHECK(json_answer());
    char probe_schema[4096];
    cb_buf b;
    cb_buf_init(&b);
    T_EQ_INT(cb_js_mcp_input_schema(&b, &g_tools[0]), CB_OK);
    cb_strlcpy(probe_schema, cb_buf_cstr(&b), sizeof probe_schema);
    cb_buf_free(&b);
    char want[8192];
    snprintf(want, sizeof want,
             "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"tools\":["
             "{\"name\":\"probe\",\"title\":\"Probe\",\"description\":\"Tests the module.\","
             "\"annotations\":{\"readOnlyHint\":false,\"destructiveHint\":false,\"idempotentHint\":true},\"inputSchema\":%s},"
             "{\"name\":\"other\",\"description\":\"Another.\","
             "\"annotations\":{\"readOnlyHint\":true,\"destructiveHint\":true,\"idempotentHint\":false},"
             "\"inputSchema\":{\"type\":\"object\",\"properties\":{}}}]}}",
             probe_schema);
    T_CHECK(body_is(want));
    // The table's order, not a sorted one.
    cb_mcp_tool t = g_tools[0];
    g_tools[0] = g_tools[1];
    g_tools[1] = t;
    post("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}");
    char name[16];
    T_CHECK(cb_json_get_str(g_a.body, g_a.len, "result.tools.0.name", name, sizeof name) && strcmp(name, "other") == 0);
    g_tools[1] = g_tools[0];
    g_tools[0] = t;
    teardown();
}

// ---- the function and mcp_before -------------------------------------------------------------------------

static void before_runs_first_and_may_answer(void) {
    setup();
    g_app.mcp_before = t_before;
    sign_in();
    char m[128];
    // A preamble: before, then the function, one result.
    g_before_mode = 't';
    g_mode = M_ECHO;
    call("probe", "{\"text\":\"hi\"}");
    T_EQ_STR(g_trace, "before,fn,");
    T_EQ_STR(g_before_tool, "probe");
    T_EQ_STR(g_before_user, "MCPER");
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"note: \"},"
                    "{\"type\":\"text\",\"text\":\"hi\"}],\"isError\":false}}"));
    // Validation comes first: arguments the table refuses never reach the gate.
    g_trace[0] = 0;
    call("probe", "{}");
    T_EQ_STR(g_trace, "");
    // A gate that fails the call answers it, and the function is not called.
    g_trace[0] = 0;
    g_before_mode = 'f';
    call("probe", "{\"text\":\"hi\"}");
    T_EQ_STR(g_trace, "before,");
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"over your limit\"}],\"isError\":true}}"));
    // One that refuses the arguments: -32602 with its message, and no call.
    g_trace[0] = 0;
    g_before_mode = 'b';
    call("other", "{}");
    T_EQ_STR(g_trace, "before,");
    T_EQ_STR(g_before_tool, "other");
    T_EQ_INT((int)err_code(), CB_MCP_ERR_PARAMS);
    T_EQ_STR(err_message(m, sizeof m), "not today");
    teardown();
}

static void what_the_function_answers(void) {
    setup();
    sign_in();
    char m[128];
    g_mode = M_TEXT;
    call("probe", "{\"text\":\"t\"}");
    T_CHECK(json_answer());
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"one and 2\"},"
                    "{\"type\":\"text\",\"text\":\"two\\n\\\"quoted\\\"\"}],\"isError\":false}}"));
    g_mode = M_FAIL;
    call("probe", "{\"text\":\"t\"}");
    T_EQ_INT(g_a.status, 200);
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"it did not work\"}],\"isError\":true}}"));
    g_mode = M_BAD_ARGS;
    call("probe", "{\"text\":\"t\"}");
    T_EQ_INT(g_a.status, 200);
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":9,\"error\":{\"code\":-32602,\"message\":\"text and n disagree\"}}"));
    // A refusal's message that is not UTF-8 would put invalid JSON on the wire: it is a misuse, -32603, logged.
    g_mode = M_BAD_ARGS_UTF8;
    uint64_t seq = cb_log_last_seq();
    call("probe", "{\"text\":\"t\"}");
    T_EQ_INT(g_a.status, 200);
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":9,\"error\":{\"code\":-32603,\"message\":\"internal error\"}}"));
    cb_log_entry e[16];
    size_t n = cb_log_read(seq, CB_LOG_WARN, e, 16);
    bool misused = false;
    for (size_t i = 0; i < n; i++)
        if (strstr(e[i].msg, "tool probe: its result could not be written") != NULL) misused = true;
    T_CHECK(misused);
    // Anything but CB_OK: -32603, logged with the tool's name, and nothing of what it wrote is sent.
    g_mode = M_RC;
    seq = cb_log_last_seq();
    call("probe", "{\"text\":\"t\"}");
    T_EQ_INT(g_a.status, 200);
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":9,\"error\":{\"code\":-32603,\"message\":\"internal error\"}}"));
    n = cb_log_read(seq, CB_LOG_WARN, e, 16);
    bool logged = false;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(e[i].msg, "tool probe: CB_E_IO") == 0) logged = true;
        T_CHECK(strstr(e[i].msg, "secret") == NULL);
    }
    T_CHECK(logged);
    // Past CB_MCP_RESULT_MAX: -32603 "result too large", logged.
    g_mode = M_LARGE;
    seq = cb_log_last_seq();
    call("probe", "{\"text\":\"t\"}");
    T_EQ_INT((int)err_code(), CB_MCP_ERR_INTERNAL);
    T_EQ_STR(err_message(m, sizeof m), "result too large");
    T_CHECK(g_a.len < 200);
    n = cb_log_read(seq, CB_LOG_WARN, e, 16);
    T_CHECK(n >= 1 && strstr(e[n - 1].msg, "tool probe: its result is over") != NULL);
    teardown();
}

static void the_result_cap_counts_the_encoded_answer(void) {
    // Raw text under the cap that the escaping takes over it: refused at the end, not sent.
    cb_mcp_result *r = cb_js_mcp_result_new();
    char *chunk = malloc(CB_MCP_RESULT_MAX);
    memset(chunk, '\n', CB_MCP_RESULT_MAX);   // each byte is written as two
    for (int i = 0; i < 5; i++) cb_mcp_text(r, chunk, 1 << 20);
    cb_buf b;
    cb_buf_init(&b);
    T_EQ_INT(cb_js_mcp_call_result(&b, (cb_span){ "1", 1 }, r), CB_E_FULL);
    T_EQ_INT((int)b.len, 0);
    cb_js_mcp_result_free(r);
    // Raw bytes just under the cap, which their escapes take over it.
    r = cb_js_mcp_result_new();
    cb_mcp_text(r, chunk, CB_MCP_RESULT_MAX - 100);
    T_EQ_INT(cb_js_mcp_call_result(&b, (cb_span){ "1", 1 }, r), CB_E_FULL);
    // Seven MiB that need no escape: sent whole.
    cb_js_mcp_result_free(r);
    r = cb_js_mcp_result_new();
    memset(chunk, 'x', 1 << 20);
    for (int i = 0; i < 7; i++) cb_mcp_text(r, chunk, 1 << 20);
    T_EQ_INT(cb_js_mcp_call_result(&b, (cb_span){ "1", 1 }, r), CB_OK);
    T_CHECK(b.len > (7u << 20) && b.len <= CB_MCP_RESULT_MAX);
    cb_js_mcp_result_free(r);
    cb_buf_free(&b);
    free(chunk);
}

static void structured_content(void) {
    setup();
    sign_in();
    g_mode = M_STRUCT;
    call("probe", "{\"text\":\"t\"}");
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"see structuredContent\"}],"
                    "\"structuredContent\":{\"who\":\"MCPER\",\"n\":-42,\"tenth\":0.1,\"third\":0.3333333333333333,\"big\":1e+300,"
                    "\"nan\":null,\"inf\":null,\"ok\":true,\"none\":null,\"list\":[1,{\"k\":\"v\\\"\"},[]],\"open\":{\"left\":false}},"
                    "\"isError\":false}}"));
    // A key inside an array: the tool misused the calls, -32603.
    g_mode = M_MISUSE;
    uint64_t seq = cb_log_last_seq();
    call("probe", "{\"text\":\"t\"}");
    T_EQ_INT((int)err_code(), CB_MCP_ERR_INTERNAL);
    cb_log_entry e[8];
    size_t n = cb_log_read(seq, CB_LOG_WARN, e, 8);
    T_CHECK(n >= 1 && strstr(e[n - 1].msg, "tool probe: its result could not be written") != NULL);
    teardown();

    // The calls alone, each misuse.
    cb_buf b;
    cb_buf_init(&b);
    cb_span id = { "1", 1 };
    cb_mcp_result *r = cb_js_mcp_result_new();
    cb_mcp_obj(r, NULL);   // the top object, and only that
    cb_mcp_ki64(r, "a", 1);
    T_EQ_INT(cb_js_mcp_call_result(&b, id, r), CB_OK);
    T_CHECK(strstr(cb_buf_cstr(&b), "\"structuredContent\":{\"a\":1}") != NULL);
    cb_js_mcp_result_free(r);
    r = cb_js_mcp_result_new();
    cb_mcp_ki64(r, NULL, 1);   // no key inside an object
    T_EQ_INT(cb_js_mcp_call_result(&b, id, r), CB_E_INVALID);
    cb_js_mcp_result_free(r);
    r = cb_js_mcp_result_new();
    cb_mcp_end(r);   // an end with nothing open
    T_EQ_INT(cb_js_mcp_call_result(&b, id, r), CB_E_INVALID);
    cb_js_mcp_result_free(r);
    r = cb_js_mcp_result_new();
    cb_mcp_ki64(r, "a", 1);
    cb_mcp_end(r);
    cb_mcp_ki64(r, "b", 2);   // after the top object closed
    T_EQ_INT(cb_js_mcp_call_result(&b, id, r), CB_E_INVALID);
    cb_js_mcp_result_free(r);
    r = cb_js_mcp_result_new();
    cb_mcp_ki64(r, "a", 1);
    cb_mcp_end(r);
    cb_mcp_ki64(r, NULL, 2);   // a second top-level value
    T_EQ_INT(cb_js_mcp_call_result(&b, id, r), CB_E_INVALID);
    cb_js_mcp_result_free(r);
    r = cb_js_mcp_result_new();
    cb_mcp_text(r, "\xc3\x28", 2);   // text that is not UTF-8
    T_EQ_INT(cb_js_mcp_call_result(&b, id, r), CB_E_INVALID);
    cb_js_mcp_result_free(r);
    r = cb_js_mcp_result_new();
    cb_mcp_textf(r, "a");   // textf with no block opens one; text opens another
    cb_mcp_textf(r, "b");
    cb_mcp_text(r, "c", 1);
    cb_mcp_textf(r, "%s", "d");
    cb_mcp_bad_args(r, "first");
    cb_mcp_bad_args(r, "second");
    T_EQ_STR(cb_js_mcp_result_bad_args(r), "first");
    cb_buf_reset(&b);
    T_EQ_INT(cb_js_mcp_call_result(&b, id, r), CB_OK);
    T_CHECK(strstr(cb_buf_cstr(&b), "[{\"type\":\"text\",\"text\":\"ab\"},{\"type\":\"text\",\"text\":\"cd\"}]") != NULL);
    cb_js_mcp_result_free(r);
    cb_buf_free(&b);
}

// ---- the route ----------------------------------------------------------------------------------------------

#define INIT "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\"}}"

static void the_origin_rule_comes_first(void) {
    setup();
    sign_in();
    // An unlisted Origin is 403 before the token is looked at (none sent here, so 401 would be next).
    T_EQ_INT(send_rq((rq){ .origin = "https://evil.example", .body = INIT }), 403);
    T_CHECK(json_answer());
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"origin not allowed\"}}"));
    T_EQ_INT(send_rq((rq){ .origin = "https://evil.example", .bearer = g_token, .body = INIT }), 403);
    // A listed one is served, with the router's CORS header; none at all is served.
    T_EQ_INT(send_rq((rq){ .origin = "https://good.example", .bearer = g_token, .body = INIT }), 200);
    T_CHECK(has_header("Access-Control-Allow-Origin", "https://good.example"));
    T_EQ_INT(send_rq((rq){ .bearer = g_token, .body = INIT }), 200);
    // The public URL's own origin is allowed with nothing listed (config.h cb_config_origin_allowed),
    // its default port written or not; a near miss of it is still refused before the token.
    T_EQ_INT(send_rq((rq){ .origin = "https://api.example", .bearer = g_token, .body = INIT }), 200);
    T_CHECK(has_header("Access-Control-Allow-Origin", "https://api.example"));
    T_EQ_INT(send_rq((rq){ .origin = "https://api.example:443", .bearer = g_token, .body = INIT }), 200);
    T_EQ_INT(send_rq((rq){ .origin = "http://api.example", .bearer = g_token, .body = INIT }), 403);
    T_EQ_INT(send_rq((rq){ .origin = "https://api.example.evil", .bearer = g_token, .body = INIT }), 403);
    // Then the token.
    T_EQ_INT(send_rq((rq){ .body = INIT }), 401);
    T_CHECK(strstr(g_a.headers, "WWW-Authenticate: Bearer resource_metadata=") != NULL);
    // GET: the Origin rule, then 405 with Allow: POST.
    T_EQ_INT(send_rq((rq){ .method = "GET", .origin = "https://evil.example" }), 403);
    T_EQ_INT(send_rq((rq){ .method = "GET" }), 405);
    T_CHECK(has_header("Allow", "POST"));
    T_CHECK(json_answer());
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"method not allowed: POST only\"}}"));
    teardown();
    // The app's own list counts as the deployment's does.
    app_init();
    static const char *const MINE[] = { "https://mine.example" };
    g_app.cors_origins = MINE;
    g_app.n_cors_origins = 1;
    boot("/mcp", "");
    sign_in();
    T_EQ_INT(send_rq((rq){ .origin = "https://mine.example", .bearer = g_token, .body = INIT }), 200);
    T_EQ_INT(send_rq((rq){ .origin = "https://good.example", .bearer = g_token, .body = INIT }), 403);
    T_EQ_INT(send_rq((rq){ .origin = "https://api.example", .bearer = g_token, .body = INIT }), 200);   // beside the app's list too
    teardown();
}

static void version_header_body_and_methods(void) {
    setup();
    sign_in();
    char m[128];
    // MCP-Protocol-Version: one of three, else 400 with a JSON-RPC error.
    T_EQ_INT(send_rq((rq){ .bearer = g_token, .version = "2025-03-26", .body = INIT }), 200);
    T_EQ_INT(send_rq((rq){ .bearer = g_token, .version = "2025-11-25", .body = INIT }), 200);
    T_EQ_INT(send_rq((rq){ .bearer = g_token, .version = "1999-01-01", .body = INIT }), 400);
    T_CHECK(json_answer());
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"unsupported MCP-Protocol-Version\"}}"));
    // initialize: the client's version when supported, else the newest; the app's name and cbase's version.
    T_EQ_INT(post(INIT), 200);
    T_CHECK(json_answer());
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{\"tools\":{}},"
                    "\"serverInfo\":{\"name\":\"unit-mcp\",\"version\":\"" CB_VERSION "\"}}}"));
    post("{\"jsonrpc\":\"2.0\",\"id\":\"s\",\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"1999-01-01\"}}");
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":\"s\",\"result\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{\"tools\":{}},"
                    "\"serverInfo\":{\"name\":\"unit-mcp\",\"version\":\"" CB_VERSION "\"}}}"));
    g_app.mcp_name = "Named";
    g_app.mcp_instructions = "Call \"probe\" first.";
    post("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"initialize\"}");
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{\"tools\":{}},"
                    "\"serverInfo\":{\"name\":\"Named\",\"version\":\"" CB_VERSION "\"},\"instructions\":\"Call \\\"probe\\\" first.\"}}"));
    // Who the server is: each field that the app gives, its icon as a data: URL with the size its own header says.
    g_app.mcp_instructions = NULL;
    g_app.mcp_title = "The \"Title\"";
    g_app.mcp_description = "What it is";
    g_app.mcp_website = "https://site.example/about";
    g_app.mcp_icon_png = ICON;
    g_app.mcp_icon_len = &ICON_LEN;
    post("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"initialize\"}");
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{\"tools\":{}},"
                    "\"serverInfo\":{\"name\":\"Named\",\"title\":\"The \\\"Title\\\"\",\"version\":\"" CB_VERSION "\",\"description\":\"What it is\","
                    "\"websiteUrl\":\"https://site.example/about\",\"icons\":[{\"src\":\"data:image/png;base64,"
                    "iVBORw0KGgoAAAANSUhEUgAAAQIAAAECCAYAAAAAAAAA\",\"mimeType\":\"image/png\",\"sizes\":[\"258x258\"]}]}}}"));
    g_app.mcp_title = g_app.mcp_description = g_app.mcp_website = g_app.mcp_icon_png = NULL;
    // ping, an unknown method, a notification and a client's answer.
    T_EQ_INT(post("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"ping\"}"), 200);
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{}}"));
    T_EQ_INT(post("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"resources/list\"}"), 200);
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":5,\"error\":{\"code\":-32601,\"message\":\"method not found\"}}"));
    T_EQ_INT(post("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"), 202);
    T_EQ_INT((int)g_a.len, 0);
    T_CHECK(has_header("Cache-Control", "no-store"));
    T_EQ_INT(post("{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"probe\"}}"), 202);   // never run
    T_EQ_INT(post("{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{}}"), 202);
    // The edge's refusals: 400, a null id.
    T_EQ_INT(post("{not json"), 400);
    T_CHECK(json_answer());
    T_EQ_INT((int)err_code(), CB_MCP_ERR_PARSE);
    T_CHECK(strstr(g_a.body, "\"id\":null") != NULL);
    T_EQ_INT(post("{\"jsonrpc\":\"2.0\",\"id\":1,\"id\":1,\"method\":\"ping\"}"), 400);
    T_EQ_INT((int)err_code(), CB_MCP_ERR_PARSE);
    T_EQ_INT(post("[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}]"), 400);
    T_EQ_INT((int)err_code(), CB_MCP_ERR_INVALID);
    T_EQ_STR(err_message(m, sizeof m), "invalid request: the body is not one JSON-RPC 2.0 message");
    T_EQ_INT(send_rq((rq){ .bearer = g_token }), 400);   // no body
    T_EQ_INT((int)err_code(), CB_MCP_ERR_PARSE);
    teardown();
}

static void the_body_cap_is_the_routes(void) {
    // The default, 1 MiB, from the route's head: one byte more is 413 before the handler runs.
    setup();
    sign_in();
    size_t big = (1u << 20) + 1;
    char *body = malloc(big);
    memset(body, ' ', big);
    memcpy(body, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}", 40);
    T_EQ_INT(send_rq((rq){ .bearer = g_token, .body = body, .body_len = big }), 413);
    T_EQ_INT(send_rq((rq){ .bearer = g_token, .body = body, .body_len = big - 1 }), 200);
    teardown();
    // The app's own.
    app_init();
    g_app.mcp_max_body = 100;
    boot("/mcp", "");
    sign_in();
    T_EQ_INT(send_rq((rq){ .bearer = g_token, .body = body, .body_len = 101 }), 413);
    T_EQ_INT(send_rq((rq){ .bearer = g_token, .body = body, .body_len = 100 }), 200);
    teardown();
    free(body);
}

static void the_route_follows_the_config(void) {
    // The resource path, and the request pool when no tool is slow.
    app_init();
    boot("/agents/mcp", "");
    bool known = false;
    const cb_route *post_r = cb_router_match(g_ctx.router, CB_M_POST, "/agents/mcp", &known);
    T_CHECK(post_r != NULL && post_r->flags == CB_ROUTE_POOL && post_r->max_body == (1u << 20));
    const cb_route *get_r = cb_router_match(g_ctx.router, CB_M_GET, "/agents/mcp", &known);
    T_CHECK(get_r != NULL && get_r->flags == CB_ROUTE_POOL);
    T_CHECK(cb_router_match(g_ctx.router, CB_M_POST, "/mcp", &known) == NULL);
    T_CHECK(!cb_router_has_slow(g_ctx.router));
    teardown();
    // One SLOW tool puts the whole route on the slow pool.
    app_init();
    g_tools[1].flags |= CB_MCP_SLOW;
    boot("/mcp", "");
    post_r = cb_router_match(g_ctx.router, CB_M_POST, "/mcp", &known);
    T_CHECK(post_r != NULL && post_r->flags == CB_ROUTE_SLOW);
    T_CHECK(cb_router_has_slow(g_ctx.router));
    sign_in();
    T_EQ_INT(post("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"ping\"}"), 200);
    g_tools[1].flags &= ~(unsigned)CB_MCP_SLOW;
    teardown();
    // No tools, no route.
    app_init();
    g_app.mcp_tools = NULL;
    g_app.n_mcp_tools = 0;
    boot("/mcp", "");
    T_CHECK(cb_router_match(g_ctx.router, CB_M_POST, "/mcp", &known) == NULL);
    teardown();
}

// ---- boot's check -----------------------------------------------------------------------------------------

static char g_err[512];

// Boot takes a square PNG of 33 to 10000 bytes with its length, and refuses the rest with a sentence.
static void boot_checks_the_icon(void) {
    app_init();
    static char png[10001];
    unsigned long len = 10000;
    memcpy(png, ICON, 33);
    g_app.mcp_icon_png = png;
    g_app.mcp_icon_len = &len;
    T_EQ_INT(cb_mcp_check(&g_app, g_err, sizeof g_err), CB_OK);
    len = 10001;
    T_EQ_INT(cb_mcp_check(&g_app, g_err, sizeof g_err), CB_E_INVALID);
    T_CHECK(strstr(g_err, "mcp_icon_png is not a square PNG of at most 10000 bytes") != NULL);
    len = 32;
    T_EQ_INT(cb_mcp_check(&g_app, g_err, sizeof g_err), CB_E_INVALID);
    len = 33;
    png[23] = 3;   // 258 by 259
    T_EQ_INT(cb_mcp_check(&g_app, g_err, sizeof g_err), CB_E_INVALID);
    png[23] = 2;
    png[1] = 'p';
    T_EQ_INT(cb_mcp_check(&g_app, g_err, sizeof g_err), CB_E_INVALID);
    png[1] = 'P';
    T_EQ_INT(cb_mcp_check(&g_app, g_err, sizeof g_err), CB_OK);
    g_app.mcp_icon_len = NULL;
    T_EQ_INT(cb_mcp_check(&g_app, g_err, sizeof g_err), CB_E_INVALID);
}

static int check_tools(cb_mcp_tool *tools, int n) {
    app_init();
    g_app.mcp_tools = tools;
    g_app.n_mcp_tools = n;
    g_err[0] = 0;
    return cb_mcp_check(&g_app, g_err, sizeof g_err);
}

// A one-tool table with one parameter.
static int check_param(cb_mcp_param p) {
    static cb_mcp_param one[1];
    one[0] = p;
    static cb_mcp_tool t[1];
    t[0] = (cb_mcp_tool){ .name = "t", .params = one, .n_params = 1, .fn = t_other };
    return check_tools(t, 1);
}

static bool err_has(const char *s) {
    bool ok = strstr(g_err, s) != NULL;
    if (!ok) fprintf(stderr, "  err: %s\n  want: %s\n", g_err, s);
    return ok;
}

// n object parameters named "c", each the one member of the one before; the last holds nothing.
static void chain_of(cb_mcp_param *chain, int n) {
    for (int i = 0; i < n; i++)
        chain[i] = (cb_mcp_param){ .name = "c", .kinds = CB_MCP_OBJECT, .props = i < n - 1 ? &chain[i + 1] : NULL, .n_props = i < n - 1 ? 1 : 0 };
}

// A parameter at depth d sits at body depth d + 3 (the top object, params, arguments), so the deepest
// table boot takes has to be callable with every level filled: not a -32700 from the edge's own limit.
static void the_deepest_table_can_be_called(void) {
    static cb_mcp_param chain[CB_MCP_PARAM_DEPTH_MAX];
    chain_of(chain, CB_MCP_PARAM_DEPTH_MAX);
    static cb_mcp_tool deep[1];
    deep[0] = (cb_mcp_tool){ .name = "deep", .params = chain, .n_params = 1, .fn = t_other };
    app_init();
    g_app.mcp_tools = deep;
    g_app.n_mcp_tools = 1;
    boot("/mcp", "https://good.example");
    sign_in();
    char args[256] = "";
    for (int i = 0; i < CB_MCP_PARAM_DEPTH_MAX; i++) strcat(args, "{\"c\":");
    strcat(args, "{}");
    for (int i = 0; i < CB_MCP_PARAM_DEPTH_MAX; i++) strcat(args, "}");
    g_trace[0] = 0;
    call("deep", args);
    T_EQ_INT(g_a.status, 200);
    T_CHECK(strstr(g_trace, "other,") != NULL);
    T_CHECK(body_is("{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"other\"}],\"isError\":false}}"));
    teardown();
}

static void boot_refuses_a_malformed_table(void) {
    T_EQ_INT(check_tools(g_tools, 2), CB_OK);
    T_EQ_INT(check_tools(NULL, 0), CB_OK);
    // No OAuth server.
    app_init();
    g_app.oauth_server = false;
    T_EQ_INT(cb_mcp_check(&g_app, g_err, sizeof g_err), CB_E_INVALID);
    T_CHECK(err_has("does not declare it (cb_app.oauth_server)"));
    app_init();
    g_app.mcp_max_body = CB_ROUTE_MAX_BODY + 1;
    T_EQ_INT(cb_mcp_check(&g_app, g_err, sizeof g_err), CB_E_INVALID);
    T_CHECK(err_has("mcp_max_body"));
    T_EQ_INT(check_tools(g_tools, -1), CB_E_INVALID);
    T_EQ_INT(check_tools(NULL, 2), CB_E_INVALID);
    // Names: empty, too long, a byte outside the set, twice.
    char n64[65], n65[66];
    memset(n64, 'a', 64);
    n64[64] = 0;
    memset(n65, 'a', 65);
    n65[65] = 0;
    cb_mcp_tool t[2] = { { .name = "a", .fn = t_other }, { .name = "b", .fn = t_other } };
    T_EQ_INT(check_tools(t, 2), CB_OK);
    t[1].name = "";
    T_EQ_INT(check_tools(t, 2), CB_E_INVALID);
    T_CHECK(err_has("MCP tool 1 is named \"\""));
    t[1].name = NULL;
    T_EQ_INT(check_tools(t, 2), CB_E_INVALID);
    t[1].name = n64;
    T_EQ_INT(check_tools(t, 2), CB_OK);
    t[1].name = n65;
    T_EQ_INT(check_tools(t, 2), CB_E_INVALID);
    t[1].name = "a.b";
    T_EQ_INT(check_tools(t, 2), CB_E_INVALID);
    t[1].name = "a b";
    T_EQ_INT(check_tools(t, 2), CB_E_INVALID);
    t[1].name = "A-z_09";
    T_EQ_INT(check_tools(t, 2), CB_OK);
    t[1].name = "a";
    T_EQ_INT(check_tools(t, 2), CB_E_INVALID);
    T_CHECK(err_has("declares the MCP tool a twice"));
    t[1].name = "b";
    t[1].fn = NULL;
    T_EQ_INT(check_tools(t, 2), CB_E_INVALID);
    T_CHECK(err_has("has no function"));
    t[1].fn = t_other;
    t[1].flags = 0x20;
    T_EQ_INT(check_tools(t, 2), CB_E_INVALID);
    T_CHECK(err_has("unknown flag"));
    t[1].flags = CB_MCP_STRICT;
    T_EQ_INT(check_tools(t, 2), CB_OK);
    t[1].flags = 0;
    t[1].n_params = 1;   // and no params
    T_EQ_INT(check_tools(t, 2), CB_E_INVALID);
    T_CHECK(err_has("n_params without params"));

    // Parameters.
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_STRING }), CB_OK);
    T_EQ_INT(check_param((cb_mcp_param){ .kinds = CB_MCP_STRING }), CB_E_INVALID);
    T_CHECK(err_has("a parameter's name is 1 to 64 bytes of A-Z, a-z, 0-9, _ and -"));
    T_EQ_INT(check_param((cb_mcp_param){ .name = n65, .kinds = CB_MCP_STRING }), CB_E_INVALID);
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p\n", .kinds = CB_MCP_STRING }), CB_E_INVALID);
    // A refusal's path uses '.' and "[i]" as separators: a name holding them (or any byte outside the tool-name set) is ambiguous.
    T_EQ_INT(check_param((cb_mcp_param){ .name = "a.b", .kinds = CB_MCP_STRING }), CB_E_INVALID);
    T_EQ_INT(check_param((cb_mcp_param){ .name = "a[0]", .kinds = CB_MCP_STRING }), CB_E_INVALID);
    T_EQ_INT(check_param((cb_mcp_param){ .name = "a b", .kinds = CB_MCP_STRING }), CB_E_INVALID);
    T_EQ_INT(check_param((cb_mcp_param){ .name = "caf\xc3\xa9", .kinds = CB_MCP_STRING }), CB_E_INVALID);
    T_EQ_INT(check_param((cb_mcp_param){ .name = "A-z_09", .kinds = CB_MCP_STRING }), CB_OK);
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p" }), CB_E_INVALID);
    T_CHECK(err_has("parameter p has no kinds, or an unknown one"));
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = 0x80 }), CB_E_INVALID);
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_INTEGER, .enum_values = COLOURS }), CB_E_INVALID);
    T_CHECK(err_has("enum_values and no STRING kind"));
    // JSON Schema's enum binds every type but validation holds strings alone: a mask that has others would advertise a schema the server does not enforce.
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_STRING | CB_MCP_INTEGER, .enum_values = COLOURS }), CB_E_INVALID);
    T_CHECK(err_has("enum_values beside a kind other than STRING and NULL"));
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_STRING | CB_MCP_NULL, .enum_values = COLOURS }), CB_OK);
    static const char *const NONE[] = { NULL };
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_STRING, .enum_values = NONE }), CB_E_INVALID);
    T_CHECK(err_has("enum_values with no value"));
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_STRING, .max_len = -1 }), CB_E_INVALID);
    T_CHECK(err_has("max_len below 0"));
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_INTEGER, .max_len = 3 }), CB_E_INVALID);
    T_CHECK(err_has("max_len beside neither STRING nor ARRAY"));
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_ARRAY, .max_len = 3, .items = &TAG }), CB_OK);
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_STRING, .items = &TAG }), CB_E_INVALID);
    T_CHECK(err_has("items and no ARRAY kind"));
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_ARRAY | CB_MCP_NULL }), CB_E_INVALID);
    T_CHECK(err_has("an ARRAY with no items"));
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_ARRAY | CB_MCP_STRING }), CB_OK);   // not the one kind
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_STRING, .strict = true }), CB_E_INVALID);
    T_CHECK(err_has("props or strict and no OBJECT kind"));
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_STRING, .props = OPTS, .n_props = 2 }), CB_E_INVALID);
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_OBJECT, .n_props = 2 }), CB_E_INVALID);
    T_CHECK(err_has("n_props without props"));
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_OBJECT, .props = OPTS, .n_props = 2, .strict = true }), CB_OK);
    // Inside: an items element and an object's members are held to the same rules, by their path.
    static const cb_mcp_param BAD_ITEM = { .kinds = CB_MCP_BOOLEAN, .max_len = 2 };
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_ARRAY, .items = &BAD_ITEM }), CB_E_INVALID);
    T_CHECK(err_has("tool t.p: parameter (items) has a max_len"));
    static const cb_mcp_param TWICE[] = { { .name = "x", .kinds = CB_MCP_STRING }, { .name = "x", .kinds = CB_MCP_STRING } };
    T_EQ_INT(check_param((cb_mcp_param){ .name = "p", .kinds = CB_MCP_OBJECT, .props = TWICE, .n_props = 2 }), CB_E_INVALID);
    T_CHECK(err_has("tool t.p: parameter x is declared twice"));
    // Nesting: CB_MCP_PARAM_DEPTH_MAX (13) levels are taken, one more is not.
    T_EQ_INT(CB_MCP_PARAM_DEPTH_MAX, 13);
    static cb_mcp_param chain[CB_MCP_PARAM_DEPTH_MAX + 1];
    chain_of(chain, CB_MCP_PARAM_DEPTH_MAX + 1);
    static cb_mcp_tool deep[1];
    deep[0] = (cb_mcp_tool){ .name = "deep", .params = &chain[1], .n_params = 1, .fn = t_other };   // the deepest allowed
    T_EQ_INT(check_tools(deep, 1), CB_OK);
    deep[0].params = &chain[0];   // one more
    T_EQ_INT(check_tools(deep, 1), CB_E_INVALID);
    T_CHECK(err_has("nests deeper than 13"));
}

// cb_boot runs the check, before anything is opened; and CB_E_NULL has its name.
static void boot_runs_the_check(void) {
    app_init();
    g_app.oauth_server = false;
    cb_provider prov;
    memset(&prov, 0, sizeof prov);
    prov.name = "test";
    prov.mode = "test";
    prov.flags = CB_PROV_TEST_CLOCK;
    prov.store = "sqlite";
    cb_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.clock_speedup = 1;
    cb_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.cfg = &cfg;
    ctx.prov = &prov;
    ctx.app = &g_app;
    char err[512] = "";
    T_EQ_INT(cb_boot(&ctx, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "the app unit-mcp declares MCP tools (cb_app.mcp_tools)") != NULL);
    T_CHECK(ctx.store == NULL && ctx.auth == NULL && ctx.router == NULL);
    cb_unboot(&ctx);
    T_EQ_STR(cb_strerror(CB_E_NULL), "CB_E_NULL");
    T_EQ_INT(CB_E_NULL, -14);
}

int main(void) {
    cb_log_init(CB_LOG_INFO, 512);
    T_RUN(getters_say_absent_null_or_another_kind);
    T_RUN(i64_is_exact);
    T_RUN(iteration_walks_nested_values);
    T_RUN(edge_refuses_what_is_not_strict_json);
    T_RUN(edge_refuses_what_is_not_one_message);
    T_RUN(validation_holds_the_table);
    T_RUN(the_kind_names_are_one_table);
    T_RUN(an_unknown_member_is_cut_on_a_character);
    T_RUN(input_schema_byte_for_byte);
    T_RUN(tools_list_keeps_the_table);
    T_RUN(a_strict_tool_refuses_an_unknown_argument);
    T_RUN(before_runs_first_and_may_answer);
    T_RUN(what_the_function_answers);
    T_RUN(the_result_cap_counts_the_encoded_answer);
    T_RUN(structured_content);
    T_RUN(the_origin_rule_comes_first);
    T_RUN(version_header_body_and_methods);
    T_RUN(the_body_cap_is_the_routes);
    T_RUN(the_route_follows_the_config);
    T_RUN(the_deepest_table_can_be_called);
    T_RUN(boot_refuses_a_malformed_table);
    T_RUN(boot_checks_the_icon);
    T_RUN(boot_runs_the_check);
    free(g_a.body);
    return T_DONE();
}
