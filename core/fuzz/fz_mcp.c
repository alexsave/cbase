// fz_mcp.c - the MCP edge (core_json.h cb_js_mcp_parse, cb_js_mcp_strict) and the argument getters
// (mcp/mcp.h): the body every MCP client POSTs, read before any tool runs, from anyone holding a token.
//
// The input is the request body, whole (an exact-size copy, not NUL-terminated).
// Invariants:
//   * the parse answers CB_OK (or CB_E_NOMEM) and one of its five kinds; BAD_JSON exactly when the strict
//     rules refuse the bytes, and what they take the tolerant reader (cb_json_valid) takes too;
//   * a request's id is a string or a number, its method a C string of at most CB_MCP_METHOD_MAX bytes;
//   * every value reached from the top (the members named below, at any depth, and every array element) is
//     itself strict JSON, of one kind, and the getters agree with that kind: a string reads (or is FULL, or
//     holds a NUL) as well-formed UTF-8 of its measured length, an integer reads as i64 and f64, a null is
//     CB_E_NULL to every getter, an array's length is its iteration's count, and nothing else reads;
//   * a string read back through a tool's result (a text block and a structured member) is written as
//     strict JSON that the tolerant reader gives back byte for byte.
#include "fz.h"

#include "core_json.h"
#include "util/err.h"
#include "util/json.h"

// The member names the walk tries on every object: the protocol's, and short ones a mutation finds.
static const char *const KEYS[] = { "jsonrpc", "id", "method", "params", "name", "arguments", "protocolVersion",
                                    "text", "a", "b", "",   "x" };

static bool utf8_ok(const unsigned char *s, size_t n) {
    for (size_t i = 0; i < n;) {
        unsigned char c = s[i];
        size_t k;
        unsigned char lo = 0x80, hi = 0xBF;
        if (c <= 0x7F) { i++; continue; }
        else if (c >= 0xC2 && c <= 0xDF) k = 1;
        else if (c >= 0xE0 && c <= 0xEF) { k = 2; if (c == 0xE0) lo = 0xA0; if (c == 0xED) hi = 0x9F; }
        else if (c >= 0xF0 && c <= 0xF4) { k = 3; if (c == 0xF0) lo = 0x90; if (c == 0xF4) hi = 0x8F; }
        else return false;
        if (i + k >= n) return false;
        if (s[i + 1] < lo || s[i + 1] > hi) return false;
        for (size_t j = 2; j <= k; j++)
            if (s[i + j] < 0x80 || s[i + j] > 0xBF) return false;
        i += k + 1;
    }
    return true;
}

// A decoded string through a tool's result and back.
static void round_trip(const char *s, size_t n) {
    cb_mcp_result *r = cb_js_mcp_result_new();
    if (!r) return;
    cb_mcp_text(r, s, n);
    cb_mcp_kstr(r, "s", s, n);
    cb_buf out;
    cb_buf_init(&out);
    int rc = cb_js_mcp_call_result(&out, (cb_span){ "1", 1 }, r);
    FZ_CHECK(rc == CB_OK || rc == CB_E_NOMEM);
    if (rc == CB_OK) {
        FZ_CHECK(cb_js_mcp_strict(cb_buf_cstr(&out), out.len) == CB_OK);
        char *back = malloc(n + 1);
        if (!back) abort();
        FZ_CHECK(cb_json_get_str(cb_buf_cstr(&out), out.len, "result.content.0.text", back, n + 1));
        FZ_CHECK(memcmp(back, s, n) == 0 && back[n] == 0);
        FZ_CHECK(cb_json_get_str(cb_buf_cstr(&out), out.len, "result.structuredContent.s", back, n + 1));
        FZ_CHECK(memcmp(back, s, n) == 0);
        free(back);
    }
    cb_buf_free(&out);
    cb_js_mcp_result_free(r);
}

// Does the first key of a strict object spell a NUL (\u0000), which a C string cannot pass back to get?
static bool first_key_has_nul(cb_mcp_val v) {
    size_t i = 1;
    while (i < v.n && v.p[i] != '"') i++;
    for (i++; i < v.n && v.p[i] != '"'; i++) {
        if (v.p[i] != '\\') continue;
        if (i + 5 < v.n && memcmp(v.p + i + 1, "u0000", 5) == 0) return true;
        i++;
    }
    return false;
}

// v, inside `depth` containers.
static void walk(cb_mcp_val v, int depth) {
    FZ_CHECK(v.n > 0 && cb_js_mcp_strict(v.p, v.n) == CB_OK);
    unsigned k = cb_mcp_kind_of(v);
    if (k == CB_MCP_OBJECT || k == CB_MCP_ARRAY) FZ_CHECK(depth + 1 <= CB_MCP_DEPTH_MAX);
    FZ_CHECK(k == CB_MCP_STRING || k == CB_MCP_INTEGER || k == CB_MCP_NUMBER || k == CB_MCP_BOOLEAN || k == CB_MCP_OBJECT ||
             k == CB_MCP_ARRAY || k == CB_MCP_NULL);
    char small[8];
    int64_t i = 0;
    double d = 0;
    bool b = false;
    size_t len = 0;
    int rs = cb_mcp_str(v, small, sizeof small, &len), ri = cb_mcp_i64(v, &i), rf = cb_mcp_f64(v, &d), rb = cb_mcp_bool(v, &b);
    int rl = cb_mcp_len(v);
    if (k == CB_MCP_NULL) {
        FZ_CHECK(rs == CB_E_NULL && ri == CB_E_NULL && rf == CB_E_NULL && rb == CB_E_NULL && rl == CB_E_NULL);
        return;
    }
    FZ_CHECK(rs == (k == CB_MCP_STRING ? rs : CB_E_INVALID));
    FZ_CHECK(ri == (k == CB_MCP_INTEGER ? CB_OK : CB_E_INVALID));
    FZ_CHECK(rb == (k == CB_MCP_BOOLEAN ? CB_OK : CB_E_INVALID));
    FZ_CHECK(k == CB_MCP_ARRAY ? rl >= 0 : rl == CB_E_INVALID);
    if (k == CB_MCP_INTEGER) FZ_CHECK(rf == CB_OK && d == (double)i);
    else if (k == CB_MCP_NUMBER) FZ_CHECK(rf == CB_OK || rf == CB_E_INVALID);
    else FZ_CHECK(rf == CB_E_INVALID);
    if (k == CB_MCP_STRING) {
        size_t m;
        int rm = cb_js_mcp_str_len(v, &m);
        FZ_CHECK(rs == CB_OK || rs == CB_E_FULL || rs == CB_E_INVALID);
        FZ_CHECK((rs == CB_E_INVALID) == (rm != CB_OK));   // INVALID only for a NUL inside
        if (rs == CB_OK) FZ_CHECK(len == m && strlen(small) == m);
        if (rs == CB_E_FULL) FZ_CHECK(small[0] == 0 && m >= sizeof small);
        if (rm == CB_OK) {
            char *s = malloc(m + 1);
            if (!s) abort();
            size_t got = 0;
            FZ_CHECK(cb_mcp_str(v, s, m + 1, &got) == CB_OK && got == m && strlen(s) == m);
            FZ_CHECK(utf8_ok((const unsigned char *)s, m));
            round_trip(s, m);
            free(s);
        }
    }
    if (k == CB_MCP_ARRAY) {
        int count = 0;
        cb_mcp_val el;
        for (cb_mcp_iter it = cb_mcp_iter_of(v); cb_mcp_next(&it, &el); count++) walk(el, depth + 1);
        FZ_CHECK(count == rl);
    }
    if (k == CB_MCP_OBJECT) {
        for (size_t j = 0; j < sizeof KEYS / sizeof KEYS[0]; j++) {
            cb_mcp_val m = cb_mcp_get(v, KEYS[j]);
            if (m.n) walk(m, depth + 1);
        }
        // The first member's name, when there is one, finds a member.
        char name[65];
        if (cb_js_mcp_first_unknown(v, NULL, 0, name, sizeof name)) {
            FZ_CHECK(utf8_ok((const unsigned char *)name, strlen(name)));
            if (strlen(name) < 60) FZ_CHECK(cb_mcp_get(v, name).n > 0 || first_key_has_nul(v));
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *body = (char *)fz_dup(data, size);
    cb_js_mcp_msg m;
    memset(&m, 0xA5, sizeof m);
    int rc = cb_js_mcp_parse(body, size, &m);
    FZ_CHECK(rc == CB_OK || rc == CB_E_NOMEM);
    int strict = cb_js_mcp_strict(body, size);
    if (rc == CB_OK) {
        FZ_CHECK(m.kind >= CB_JS_MCP_REQUEST && m.kind <= CB_JS_MCP_BAD_RPC);
        FZ_CHECK((m.kind == CB_JS_MCP_BAD_JSON) == (strict != CB_OK));
        if (strict == CB_OK) FZ_CHECK(cb_json_valid(body, size));
        if (m.kind == CB_JS_MCP_REQUEST) {
            unsigned ik = cb_mcp_kind_of((cb_mcp_val){ m.id.p, m.id.n });
            FZ_CHECK(ik == CB_MCP_STRING || ik == CB_MCP_INTEGER || ik == CB_MCP_NUMBER);
        }
        if (m.kind == CB_JS_MCP_REQUEST || m.kind == CB_JS_MCP_NOTIFICATION) {
            FZ_CHECK(strlen(m.method) <= CB_MCP_METHOD_MAX);
            if (m.params.n) walk(m.params, 1);
        }
        if (strict == CB_OK) {
            size_t s = 0;
            while (s < size && (body[s] == ' ' || body[s] == '\t' || body[s] == '\n' || body[s] == '\r')) s++;
            size_t e = size;
            while (e > s && (body[e - 1] == ' ' || body[e - 1] == '\t' || body[e - 1] == '\n' || body[e - 1] == '\r')) e--;
            walk((cb_mcp_val){ body + s, e - s }, 0);
        }
    }
    free(body);
    return 0;
}
