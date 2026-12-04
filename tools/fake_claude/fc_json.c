#include "fc_json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../lib/num_parse.h"

#define MAX_DEPTH 32

struct fcj {
    fcj_kind kind;
    bool b;
    bool is_int;
    int64_t i;
    char *s;        /* a string's text */
    size_t n;       /* members of an array or object */
    fcj **kids;
    char **keys;    /* an object's keys, parallel to kids */
};

typedef struct {
    const char *start, *p, *end;
    char *err;
    size_t err_cap;
} rd;

static void *fail(rd *r, const char *what) {
    if (r->err_cap) {
        char msg[96];
        snprintf(msg, sizeof msg, "%.40s at byte %zu", what, (size_t)(r->p - r->start));
        snprintf(r->err, r->err_cap, "%s", msg);
    }
    return NULL;
}

void fcj_free(fcj *v) {
    if (!v) return;
    free(v->s);
    for (size_t i = 0; i < v->n; i++) {
        fcj_free(v->kids[i]);
        if (v->keys) free(v->keys[i]);
    }
    free(v->kids);
    free(v->keys);
    free(v);
}

static void skip_ws(rd *r) {
    while (r->p < r->end && (*r->p == ' ' || *r->p == '\t' || *r->p == '\n' || *r->p == '\r')) r->p++;
}

static fcj *node(fcj_kind k) {
    fcj *v = calloc(1, sizeof *v);
    if (v) v->kind = k;
    return v;
}

static int hex4(const char *p) {
    int v = 0;
    for (int i = 0; i < 4; i++) {
        char c = p[i];
        int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (d < 0) return -1;
        v = v * 16 + d;
    }
    return v;
}

static size_t put_utf8(char *o, uint32_t cp) {
    if (cp < 0x80) { o[0] = (char)cp; return 1; }
    if (cp < 0x800) { o[0] = (char)(0xC0 | (cp >> 6)); o[1] = (char)(0x80 | (cp & 0x3F)); return 2; }
    if (cp < 0x10000) {
        o[0] = (char)(0xE0 | (cp >> 12)); o[1] = (char)(0x80 | ((cp >> 6) & 0x3F)); o[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    o[0] = (char)(0xF0 | (cp >> 18)); o[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    o[2] = (char)(0x80 | ((cp >> 6) & 0x3F)); o[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

/* Length of the well-formed UTF-8 sequence at p (overlongs, surrogates and > U+10FFFF refused), or 0. */
static size_t utf8_len(const unsigned char *p, const unsigned char *end) {
    if (p[0] < 0x80) return 1;
    size_t n = p[0] >= 0xC2 && p[0] <= 0xDF ? 2 : (p[0] >= 0xE0 && p[0] <= 0xEF) ? 3 : (p[0] >= 0xF0 && p[0] <= 0xF4) ? 4 : 0;
    if (n == 0 || (size_t)(end - p) < n) return 0;
    for (size_t i = 1; i < n; i++)
        if ((p[i] & 0xC0) != 0x80) return 0;
    if (p[0] == 0xE0 && p[1] < 0xA0) return 0;
    if (p[0] == 0xED && p[1] > 0x9F) return 0;
    if (p[0] == 0xF0 && p[1] < 0x90) return 0;
    if (p[0] == 0xF4 && p[1] > 0x8F) return 0;
    return n;
}

/* A string after its opening quote; the text is malloc'd. */
static char *read_string(rd *r) {
    char *out = malloc((size_t)(r->end - r->p) + 1);   /* the decoded text is never longer than the escaped one */
    if (!out) return fail(r, "out of memory");
    size_t n = 0;
    while (r->p < r->end) {
        unsigned char c = (unsigned char)*r->p;
        if (c == '"') {
            r->p++;
            out[n] = 0;
            return out;
        }
        if (c < 0x20) break;
        if (c == '\\') {
            if (++r->p >= r->end) break;
            char e = *r->p++;
            switch (e) {
            case '"': out[n++] = '"'; break;
            case '\\': out[n++] = '\\'; break;
            case '/': out[n++] = '/'; break;
            case 'b': out[n++] = '\b'; break;
            case 'f': out[n++] = '\f'; break;
            case 'n': out[n++] = '\n'; break;
            case 'r': out[n++] = '\r'; break;
            case 't': out[n++] = '\t'; break;
            case 'u': {
                if (r->end - r->p < 4) goto bad;
                int u = hex4(r->p);
                if (u < 0) goto bad;
                r->p += 4;
                uint32_t cp = (uint32_t)u;
                if (cp >= 0xD800 && cp <= 0xDBFF) {
                    if (r->end - r->p < 6 || r->p[0] != '\\' || r->p[1] != 'u') goto bad;
                    int lo = hex4(r->p + 2);
                    if (lo < 0xDC00 || lo > 0xDFFF) goto bad;
                    r->p += 6;
                    cp = 0x10000 + ((cp - 0xD800) << 10) + ((uint32_t)lo - 0xDC00);
                } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                    goto bad;
                }
                if (cp == 0) goto bad;   /* a NUL cannot live in a C string */
                n += put_utf8(out + n, cp);
                break;
            }
            default: goto bad;
            }
            continue;
        }
        size_t k = utf8_len((const unsigned char *)r->p, (const unsigned char *)r->end);
        if (k == 0) break;
        memcpy(out + n, r->p, k);
        n += k;
        r->p += k;
    }
bad:
    free(out);
    return fail(r, "bad string");
}

static fcj *read_value(rd *r, int depth);

static bool push(fcj *v, fcj *kid, char *key) {
    fcj **k = realloc(v->kids, (v->n + 1) * sizeof *k);
    if (!k) return false;
    v->kids = k;
    if (v->kind == FCJ_OBJ) {
        char **ks = realloc(v->keys, (v->n + 1) * sizeof *ks);
        if (!ks) return false;
        v->keys = ks;
        v->keys[v->n] = key;
    }
    v->kids[v->n++] = kid;
    return true;
}

static fcj *read_number(rd *r) {
    const char *s = r->p;
    const char *p = s;
    if (p < r->end && *p == '-') p++;
    if (p >= r->end) return fail(r, "bad number");
    if (*p == '0') p++;
    else if (*p >= '1' && *p <= '9') while (p < r->end && *p >= '0' && *p <= '9') p++;
    else return fail(r, "bad number");
    const char *int_end = p;
    if (p < r->end && *p == '.') {
        p++;
        if (p >= r->end || *p < '0' || *p > '9') return fail(r, "bad number");
        while (p < r->end && *p >= '0' && *p <= '9') p++;
    }
    if (p < r->end && (*p == 'e' || *p == 'E')) {
        p++;
        if (p < r->end && (*p == '+' || *p == '-')) p++;
        if (p >= r->end || *p < '0' || *p > '9') return fail(r, "bad number");
        while (p < r->end && *p >= '0' && *p <= '9') p++;
    }
    fcj *v = node(FCJ_NUM);
    if (!v) return fail(r, "out of memory");
    if (p == int_end) v->is_int = num_parse_i64(s, (size_t)(p - s), INT64_MIN + 1, INT64_MAX, &v->i);
    r->p = p;
    return v;
}

static bool lit(rd *r, const char *w) {
    size_t n = strlen(w);
    if ((size_t)(r->end - r->p) < n || memcmp(r->p, w, n) != 0) return false;
    r->p += n;
    return true;
}

static fcj *read_value(rd *r, int depth) {
    if (depth > MAX_DEPTH) return fail(r, "too deep");
    skip_ws(r);
    if (r->p >= r->end) return fail(r, "unexpected end");
    char c = *r->p;
    fcj *v;
    if (c == '"') {
        r->p++;
        char *s = read_string(r);
        if (!s) return NULL;
        v = node(FCJ_STR);
        if (!v) { free(s); return fail(r, "out of memory"); }
        v->s = s;
        return v;
    }
    if (c == '{' || c == '[') {
        bool obj = c == '{';
        char close = obj ? '}' : ']';
        r->p++;
        v = node(obj ? FCJ_OBJ : FCJ_ARR);
        if (!v) return fail(r, "out of memory");
        skip_ws(r);
        if (r->p < r->end && *r->p == close) { r->p++; return v; }
        for (;;) {
            char *key = NULL;
            skip_ws(r);
            if (obj) {
                if (r->p >= r->end || *r->p != '"') { fcj_free(v); return fail(r, "expected a key"); }
                r->p++;
                key = read_string(r);
                if (!key) { fcj_free(v); return NULL; }
                for (size_t i = 0; i < v->n; i++)
                    if (strcmp(v->keys[i], key) == 0) { free(key); fcj_free(v); return fail(r, "duplicate key"); }
                skip_ws(r);
                if (r->p >= r->end || *r->p != ':') { free(key); fcj_free(v); return fail(r, "expected a colon"); }
                r->p++;
            }
            fcj *kid = read_value(r, depth + 1);
            if (!kid) { free(key); fcj_free(v); return NULL; }
            if (!push(v, kid, key)) { free(key); fcj_free(kid); fcj_free(v); return fail(r, "out of memory"); }
            skip_ws(r);
            if (r->p < r->end && *r->p == ',') { r->p++; continue; }
            if (r->p < r->end && *r->p == close) { r->p++; return v; }
            fcj_free(v);
            return fail(r, "expected a comma or the end");
        }
    }
    if (c == '-' || (c >= '0' && c <= '9')) return read_number(r);
    if (lit(r, "true")) { v = node(FCJ_BOOL); if (v) v->b = true; return v ? v : fail(r, "out of memory"); }
    if (lit(r, "false")) { v = node(FCJ_BOOL); return v ? v : fail(r, "out of memory"); }
    if (lit(r, "null")) { v = node(FCJ_NULL); return v ? v : fail(r, "out of memory"); }
    return fail(r, "unexpected byte");
}

fcj *fcj_parse(const char *s, size_t n, char *err, size_t err_cap) {
    rd r = { s, s, s + n, err, err_cap };
    if (err_cap) err[0] = 0;
    fcj *v = read_value(&r, 0);
    if (!v) return NULL;
    skip_ws(&r);
    if (r.p != r.end) {
        fcj_free(v);
        fail(&r, "bytes after the value");
        return NULL;
    }
    return v;
}

fcj_kind fcj_kind_of(const fcj *v) { return v ? v->kind : FCJ_NULL; }

const fcj *fcj_get(const fcj *obj, const char *key) {
    if (!obj || obj->kind != FCJ_OBJ) return NULL;
    for (size_t i = 0; i < obj->n; i++)
        if (strcmp(obj->keys[i], key) == 0) return obj->kids[i];
    return NULL;
}

const char *fcj_str(const fcj *v) { return v && v->kind == FCJ_STR ? v->s : NULL; }
bool fcj_int(const fcj *v, int64_t *out) {
    if (!v || v->kind != FCJ_NUM || !v->is_int) return false;
    *out = v->i;
    return true;
}
bool fcj_bool(const fcj *v, bool *out) {
    if (!v || v->kind != FCJ_BOOL) return false;
    *out = v->b;
    return true;
}
size_t fcj_len(const fcj *v) { return v && (v->kind == FCJ_ARR || v->kind == FCJ_OBJ) ? v->n : 0; }
const fcj *fcj_at(const fcj *arr, size_t i) { return arr && arr->kind == FCJ_ARR && i < arr->n ? arr->kids[i] : NULL; }
const char *fcj_get_str(const fcj *obj, const char *key) { return fcj_str(fcj_get(obj, key)); }

bool fcj_has_str(const fcj *arr, const char *s) {
    for (size_t i = 0; i < fcj_len(arr); i++) {
        const char *e = fcj_str(fcj_at(arr, i));
        if (e && strcmp(e, s) == 0) return true;
    }
    return false;
}

size_t fcj_quote(char *out, size_t cap, const char *s) {
    size_t n = 0;
#define PUT(ch) do { if (n + 1 < cap) out[n] = (ch); n++; } while (0)
    PUT('"');
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"' || *p == '\\') { PUT('\\'); PUT((char)*p); }
        else if (*p == '\n') { PUT('\\'); PUT('n'); }
        else if (*p == '\r') { PUT('\\'); PUT('r'); }
        else if (*p == '\t') { PUT('\\'); PUT('t'); }
        else if (*p < 0x20) {
            static const char HEX[] = "0123456789abcdef";
            PUT('\\'); PUT('u'); PUT('0'); PUT('0'); PUT(HEX[*p >> 4]); PUT(HEX[*p & 15]);
        } else PUT((char)*p);
    }
    PUT('"');
    if (cap) out[n < cap ? n : cap - 1] = 0;
#undef PUT
    return n;
}
