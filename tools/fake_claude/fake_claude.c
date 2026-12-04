/* fake_claude: a connector session as Claude plays it, in C, so `make check` can walk a whole OAuth trip against
 * an MCP server on cbase with no network and no npm (docs/OAUTH.md section 8 is the behaviour imitated, and
 * tools/oauth_conformance/driver.mjs is the SDK-based walk this one does at least all of).
 * Test tool, never shipped. It speaks plain HTTP to loopback only. README.md lists what it checks and what it
 * leaves out.
 *
 * One run is one session. Each step prints `ok <step>: ...` when it holds and the first one that does not prints
 * one line `FAIL <step>: <what was expected> / <what came back>` and ends the run with status 1; a run that got
 * through every step it was asked for prints PASS last.
 *
 * Randomness: the PKCE verifier and the state come from lib/rng.h's splitmix64, seeded from --seed through
 * lib/fnv.h, so a run is reproducible. They guard nothing here (the fake and the server are both under test), so a
 * secret-grade source would add nothing. */
#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "fc_http.h"
#include "fc_json.h"
#include "../../lib/b64/b64.h"
#include "../../lib/fnv.h"
#include "../../lib/num_parse.h"
#include "../../lib/rng.h"
#include "../../lib/sha256.h"

#define TIMEOUT_MS 15000   /* Claude waits 10 s for discovery and token, 30 s for a refresh; one bound for all */
#define URL_MAX 1024
#define PROTOCOL_VERSION "2025-06-18"

typedef enum {
    S_CHALLENGE, S_RESOURCE, S_ASMETA, S_REGISTER, S_AUTHORIZE, S_LOGIN, S_CONSENT, S_CODE, S_TOKEN, S_MCP, S_REFRESH,
    S_REVOKE, N_STEPS
} step_id;

static const char *const STEP_NAME[N_STEPS] = {
    "challenge", "resource", "asmeta", "register", "authorize", "login", "consent", "code", "token", "mcp", "refresh", "revoke",
};

#define MAX_CALLS 8
typedef struct {
    char mcp_url[URL_MAX];
    char user[128], password[256];
    char redirect_uri[URL_MAX];
    char client_name[128];
    char seed[128];
    bool deny;
    bool run[N_STEPS];
    char *call_name[MAX_CALLS];
    char *call_args[MAX_CALLS];
    int n_calls;
    int64_t grace_ms;   /* how long a spent refresh token is a retry and not reuse (cbase: 10 s) */
} opts;

static opts O;

/* ---- what a run learns, step by step ---- */

typedef struct { char name[64]; char value[1100]; } field;
#define MAX_FIELDS 24
typedef struct {
    bool form;
    bool bad;              /* a tag or value too long to hold, or more fields than a login page has */
    bool has_script;
    bool allow_button, deny_button;
    char action[1100];
    field in[MAX_FIELDS];
    int n_in;
    char error[200];       /* the page's visible error text */
} page;

typedef struct {
    char rm_url[URL_MAX], challenge_scope[256];
    bool have_challenge_scope;
    char resource[URL_MAX];
    char issuer[URL_MAX];
    char prm_scopes[256];  /* the resource document's scopes_supported, blank-separated */
    char authz[URL_MAX], token[URL_MAX], reg[URL_MAX], revoke[URL_MAX];
    bool offline, iss_param;
    char client_id[128];
    char verifier[64], challenge[64], state[32];
    uint64_t rng;
    char scope_sent[300];
    char cookie[8][160];   /* name=value of each cookie the pages set */
    int n_cookie;
    page *pg;
    char page_url[URL_MAX * 2];   /* where the page in pg came from: a relative form action resolves against it */
    char post_url[URL_MAX];       /* the URL the last form post went to */
    char location[2048];
    char code[512];
    char access[2048], refresh[512], granted[256];
    char proto[32], session_id[128];
    bool refresh_dead;     /* the refresh token of this session was spent by the rotation check */
} state;

static state S;

/* ---- output ---- */

static void say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
    fflush(stdout);
}

static int fail(step_id s, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static int fail(step_id s, const char *fmt, ...) {
    char msg[1500];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    /* One line: a body or a header may carry a newline. */
    for (char *p = msg; *p; p++)
        if (*p == '\n' || *p == '\r') *p = ' ';
    printf("FAIL %s: %s\n", STEP_NAME[s], msg);
    fflush(stdout);
    return 1;
}

/* snprintf that says whether it fitted, so no caller carries a silent truncation. */
static bool fmt(char *out, size_t cap, const char *f, ...) __attribute__((format(printf, 3, 4)));
static bool fmt(char *out, size_t cap, const char *f, ...) {
    va_list ap;
    va_start(ap, f);
    int n = vsnprintf(out, cap, f, ap);
    va_end(ap);
    return n >= 0 && (size_t)n < cap;
}

static bool ci_contains(const char *hay, const char *needle);

/* What came back, short: the status and the start of the body. */
static const char *got(const fc_resp *r, char *out, size_t cap) {
    char ct[80] = "";
    fc_header(r, "Content-Type", ct, sizeof ct);
    char snip[160];
    /* A page's markup says nothing a status and a content type do not; its error text is added where it matters. */
    size_t n = ci_contains(ct, "html") ? 0 : r->body.len < sizeof snip - 1 ? r->body.len : sizeof snip - 1;
    memcpy(snip, r->body.p ? r->body.p : "", n);
    snip[n] = 0;
    fmt(out, cap, "%d %s %.150s", r->status, ct, snip);
    return out;
}

/* Does hay hold needle, ignoring case? (strcasestr is a GNU extension.) */
static bool ci_contains(const char *hay, const char *needle) {
    size_t n = strlen(needle);
    for (; *hay; hay++)
        if (strncasecmp(hay, needle, n) == 0) return true;
    return false;
}

/* ---- URLs ---- */

/* "http://host:port" of url into out. */
static bool origin_of(const char *url, char *out, size_t cap) {
    const char *p = strstr(url, "://");
    if (!p) return false;
    p += 3;
    size_t n = (size_t)(p - url) + strcspn(p, "/?#");
    if (n + 1 > cap) return false;
    memcpy(out, url, n);
    out[n] = 0;
    return true;
}

/* The path of url (no query), "" for none. */
static bool path_of(const char *url, char *out, size_t cap) {
    const char *p = strstr(url, "://");
    if (!p) return false;
    p += 3;
    p += strcspn(p, "/?#");
    size_t n = strcspn(p, "?#");
    if (n + 1 > cap) return false;
    memcpy(out, p, n);
    out[n] = 0;
    return true;
}

/* Canonical form of a resource URL (docs/OAUTH.md section 8): lowercase scheme and host, the default port, the
 * trailing slash and the fragment dropped. */
static bool canon(const char *url, char *out, size_t cap) {
    char tmp[URL_MAX];
    if (!fmt(tmp, sizeof tmp, "%s", url)) return false;
    char *h = strstr(tmp, "://");
    if (!h) return false;
    h += 3;
    size_t hn = strcspn(h, "/?#");
    for (char *q = tmp; q < h + hn; q++) *q = (char)tolower((unsigned char)*q);
    tmp[strcspn(tmp, "#")] = 0;
    h = strstr(tmp, "://") + 3;
    hn = strcspn(h, "/?#");
    if (hn > 3 && strncmp(h + hn - 3, ":80", 3) == 0 && strncmp(tmp, "http://", 7) == 0) memmove(h + hn - 3, h + hn, strlen(h + hn) + 1);
    size_t n = strlen(tmp);
    if (n && tmp[n - 1] == '/') tmp[n - 1] = 0;
    return fmt(out, cap, "%s", tmp);
}

/* Is url the issuer or a path under it? A prefix that stops mid-segment (issuer /open, url /openloops) is not. */
static bool inside(const char *url, const char *issuer) {
    size_t n = strlen(issuer);
    return strncmp(url, issuer, n) == 0 && (url[n] == '/' || url[n] == '?' || url[n] == 0);
}

/* Does the path of url hold a `.` or `..` segment, plain or percent-encoded (%2e in any case)? A browser removes
 * those before it sends, so the URL the server meant and the one it would be asked for differ, and a textual
 * "inside the issuer" test would say yes to a path that leaves it. */
static bool has_dot_segment(const char *url) {
    const char *p = strstr(url, "://");
    if (!p) return false;
    p += 3;
    p += strcspn(p, "/?#");
    size_t plen = strcspn(p, "?#");
    for (size_t i = 0; i < plen;) {
        if (p[i] == '/') {
            i++;
            continue;
        }
        size_t dots = 0;
        bool only_dots = true;
        while (i < plen && p[i] != '/') {
            if (p[i] == '.') { dots++; i++; }
            else if (i + 2 < plen && p[i] == '%' && p[i + 1] == '2' && (p[i + 2] == 'e' || p[i + 2] == 'E')) { dots++; i += 3; }
            else { only_dots = false; i++; }
        }
        if (only_dots && (dots == 1 || dots == 2)) return true;
    }
    return false;
}

/* url resolved against base, for the shapes a form action takes. false for what a browser would take elsewhere. */
static bool resolve(const char *base, const char *ref, char *out, size_t cap) {
    if (strncmp(ref, "http://", 7) == 0 || strncmp(ref, "https://", 8) == 0) return fmt(out, cap, "%s", ref);
    if (strncmp(ref, "//", 2) == 0) return false;
    char origin[URL_MAX];
    if (!origin_of(base, origin, sizeof origin)) return false;
    if (ref[0] == '/') return fmt(out, cap, "%s%s", origin, ref);
    char dir[URL_MAX];
    if (!path_of(base, dir, sizeof dir)) return false;
    char *slash = strrchr(dir, '/');
    if (slash) slash[1] = 0;
    else dir[0] = 0;
    return fmt(out, cap, "%s%s%s%s", origin, dir[0] ? "" : "/", dir, ref);
}

/* The percent-decoded value of name in a query string (without the '?'), or false. */
static bool qparam(const char *query, const char *name, char *out, size_t cap) {
    size_t nl = strlen(name);
    for (const char *q = query; *q;) {
        size_t n = strcspn(q, "&#");
        if (n > nl && strncmp(q, name, nl) == 0 && q[nl] == '=') return fc_pct_decode(q + nl + 1, n - nl - 1, out, cap);
        q += n;
        if (*q == '&') q++;
        else break;
    }
    return false;
}

/* ---- HTML: forms, inputs, buttons and their attributes, nothing else ---- */

typedef struct {
    char name[24];
    struct { char k[24]; char v[1100]; } a[12];
    int n;
    bool overflow;
} tag;

static void entity_decode(char *s) {
    char *o = s;
    for (const char *p = s; *p;) {
        if (strncmp(p, "&amp;", 5) == 0) { *o++ = '&'; p += 5; }
        else if (strncmp(p, "&lt;", 4) == 0) { *o++ = '<'; p += 4; }
        else if (strncmp(p, "&gt;", 4) == 0) { *o++ = '>'; p += 4; }
        else if (strncmp(p, "&quot;", 6) == 0) { *o++ = '"'; p += 6; }
        else if (strncmp(p, "&#39;", 5) == 0) { *o++ = '\''; p += 5; }
        else *o++ = *p++;
    }
    *o = 0;
}

/* Reads the tag at p (which is '<'); returns the byte after '>', or NULL when the tag does not end. */
static const char *read_tag(const char *p, tag *t) {
    memset(t, 0, sizeof *t);
    p++;
    size_t n = 0;
    while (*p && !isspace((unsigned char)*p) && *p != '>' && !(*p == '/' && n > 0)) {
        if (n + 1 < sizeof t->name) t->name[n++] = (char)tolower((unsigned char)*p);
        else t->overflow = true;
        p++;
    }
    for (;;) {
        while (*p && (isspace((unsigned char)*p) || *p == '/')) p++;
        if (!*p) return NULL;
        if (*p == '>') return p + 1;
        char key[24];
        size_t kn = 0;
        while (*p && !isspace((unsigned char)*p) && *p != '=' && *p != '>' && *p != '/') {
            if (kn + 1 < sizeof key) key[kn++] = (char)tolower((unsigned char)*p);
            else t->overflow = true;
            p++;
        }
        key[kn] = 0;
        char val[1100];
        size_t vn = 0;
        val[0] = 0;
        if (*p == '=') {
            p++;
            char q = (*p == '"' || *p == '\'') ? *p++ : 0;
            while (*p && (q ? *p != q : (!isspace((unsigned char)*p) && *p != '>'))) {
                if (vn + 1 < sizeof val) val[vn++] = *p;
                else t->overflow = true;
                p++;
            }
            if (q) {
                if (!*p) return NULL;
                p++;
            }
            val[vn] = 0;
        }
        if (t->n < 12) {
            memcpy(t->a[t->n].k, key, kn + 1);
            memcpy(t->a[t->n].v, val, vn + 1);
            entity_decode(t->a[t->n].v);
            t->n++;
        } else t->overflow = true;
    }
}

static const char *attr(const tag *t, const char *k) {
    for (int i = 0; i < t->n; i++)
        if (strcmp(t->a[i].k, k) == 0) return t->a[i].v;
    return NULL;
}

/* The first form of the page: its action, the hidden inputs in order, whether it offers an Allow and a Deny button. */
static void parse_page(const char *html, page *pg) {
    memset(pg, 0, sizeof *pg);
    bool in_form = false, done_form = false;
    for (const char *p = html; (p = strchr(p, '<'));) {
        if (strncmp(p, "<!--", 4) == 0) {
            p = strstr(p + 4, "-->");
            if (!p) break;
            p += 3;
            continue;
        }
        tag t;
        const char *next = read_tag(p, &t);
        if (!next) break;
        if (t.overflow) pg->bad = true;
        if (strcmp(t.name, "script") == 0) pg->has_script = true;
        else if (strcmp(t.name, "form") == 0 && !done_form) {
            const char *m = attr(&t, "method"), *a = attr(&t, "action");
            if (m && strcasecmp(m, "post") == 0 && a) {
                pg->form = true;
                in_form = true;
                snprintf(pg->action, sizeof pg->action, "%s", a);
            }
        } else if (strcmp(t.name, "/form") == 0 && in_form) {
            in_form = false;
            done_form = true;
        } else if (strcmp(t.name, "input") == 0 && in_form) {
            const char *ty = attr(&t, "type"), *nm = attr(&t, "name"), *v = attr(&t, "value");
            if (ty && strcasecmp(ty, "hidden") == 0 && nm) {
                if (pg->n_in == MAX_FIELDS) pg->bad = true;
                else {
                    snprintf(pg->in[pg->n_in].name, sizeof pg->in[0].name, "%s", nm);
                    snprintf(pg->in[pg->n_in].value, sizeof pg->in[0].value, "%s", v ? v : "");
                    pg->n_in++;
                }
            }
        } else if (strcmp(t.name, "button") == 0 && in_form) {
            const char *nm = attr(&t, "name"), *v = attr(&t, "value");
            if (nm && v && strcmp(nm, "decision") == 0) {
                if (strcmp(v, "allow") == 0) pg->allow_button = true;
                if (strcmp(v, "deny") == 0) pg->deny_button = true;
            }
        } else if (strcmp(t.name, "p") == 0) {
            const char *c = attr(&t, "class");
            if (c && strstr(c, "error") && !pg->error[0]) {
                size_t n = strcspn(next, "<");
                if (n >= sizeof pg->error) n = sizeof pg->error - 1;
                memcpy(pg->error, next, n);
                pg->error[n] = 0;
                entity_decode(pg->error);
            }
        }
        p = next;
    }
}

/* ---- the wire, with a step's name on a failure ---- */

/* One request; on a failure to get an answer at all the FAIL line is printed and false returned. */
static bool call(step_id s, const char *method, const char *url, const char *const *headers, const void *body, size_t n, fc_resp *r) {
    char err[300];
    if (fc_http(method, url, headers, body, n, TIMEOUT_MS, r, err, sizeof err)) return true;
    fail(s, "an answer to %s %s / %s", method, url, err);
    return false;
}

static void jar_take(const fc_resp *r) {
    char v[300];
    for (int i = 0; fc_header_nth(r, "Set-Cookie", i, v, sizeof v); i++) {
        v[strcspn(v, ";")] = 0;
        char *eq = strchr(v, '=');
        if (!eq) continue;
        int slot = S.n_cookie;
        for (int k = 0; k < S.n_cookie; k++)
            if (strncmp(S.cookie[k], v, (size_t)(eq - v) + 1) == 0) slot = k;
        if (slot == S.n_cookie && S.n_cookie == 8) continue;
        if (strlen(v) >= sizeof S.cookie[0]) continue;
        strcpy(S.cookie[slot], v);
        if (slot == S.n_cookie) S.n_cookie++;
    }
}

/* ---- the steps ---- */

static const char INIT_BODY[] =
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"" PROTOCOL_VERSION "\","
    "\"capabilities\":{},\"clientInfo\":{\"name\":\"claude-ai\",\"version\":\"0.1.0\"}}}";

/* 1. The first call, with no token: 401 and a challenge naming the resource metadata. */
static int step_challenge(void) {
    fc_resp r;
    const char *hdr[] = { "Content-Type: application/json", "Accept: application/json, text/event-stream", NULL };
    if (!call(S_CHALLENGE, "POST", O.mcp_url, hdr, INIT_BODY, sizeof INIT_BODY - 1, &r)) return 1;
    char w[1500], b[300];
    int rc = 0;
    if (r.status != 401) rc = fail(S_CHALLENGE, "401 for an initialize with no token / %s", got(&r, b, sizeof b));
    else if (!fc_header(&r, "WWW-Authenticate", w, sizeof w) || strncasecmp(w, "Bearer", 6) != 0)
        rc = fail(S_CHALLENGE, "WWW-Authenticate: Bearer ... on the 401 / %s", fc_header(&r, "WWW-Authenticate", w, sizeof w) ? w : "no such header");
    else if (!fc_auth_param(w, "resource_metadata", S.rm_url, sizeof S.rm_url))
        rc = fail(S_CHALLENGE, "resource_metadata=\"...\" in the challenge (RFC 9728 section 5.1) / %s", w);
    else {
        S.have_challenge_scope = fc_auth_param(w, "scope", S.challenge_scope, sizeof S.challenge_scope);
        say("ok challenge: 401, resource_metadata %s, scope %s", S.rm_url, S.have_challenge_scope ? S.challenge_scope : "(none)");
    }
    fc_resp_free(&r);
    return rc;
}

/* The JSON body of an answer that must be a 200 JSON document; NULL after a FAIL line. */
static fcj *json_doc(step_id s, const char *what, const fc_resp *r, int want_status) {
    char b[300], ct[120] = "", err[120];
    if (r->status != want_status) {
        fail(s, "%d from %s / %s", want_status, what, got(r, b, sizeof b));
        return NULL;
    }
    fc_header(r, "Content-Type", ct, sizeof ct);
    if (!ci_contains(ct, "json")) {
        fail(s, "a JSON content type from %s / %s", what, got(r, b, sizeof b));
        return NULL;
    }
    fcj *v = fcj_parse(r->body.p ? r->body.p : "", r->body.len, err, sizeof err);
    if (!v) {
        fail(s, "a JSON document from %s / %s (%s)", what, got(r, b, sizeof b), err);
        return NULL;
    }
    if (fcj_kind_of(v) != FCJ_OBJ) {
        fail(s, "a JSON object from %s / %s", what, got(r, b, sizeof b));
        fcj_free(v);
        return NULL;
    }
    return v;
}

/* 2. The protected resource metadata (RFC 9728). */
static int step_resource(void) {
    char url[URL_MAX];
    if (!S.rm_url[0]) {
        char origin[URL_MAX], path[URL_MAX];
        if (!origin_of(O.mcp_url, origin, sizeof origin) || !path_of(O.mcp_url, path, sizeof path) ||
            !fmt(url, sizeof url, "%s/.well-known/oauth-protected-resource%s", origin, path))
            return fail(S_RESOURCE, "the MCP URL to hold an origin and a path / %s", O.mcp_url);
    } else if (!fmt(url, sizeof url, "%s", S.rm_url)) return fail(S_RESOURCE, "a URL that fits / %s", S.rm_url);
    fc_resp r;
    if (!call(S_RESOURCE, "GET", url, NULL, NULL, 0, &r)) return 1;
    fcj *d = json_doc(S_RESOURCE, url, &r, 200);
    fc_resp_free(&r);
    if (!d) return 1;
    int rc = 0;
    const char *res = fcj_get_str(d, "resource");
    char want[URL_MAX] = "", have[URL_MAX] = "";
    const fcj *as = fcj_get(d, "authorization_servers");
    const char *iss = fcj_str(fcj_at(as, 0));
    if (!canon(O.mcp_url, want, sizeof want)) rc = fail(S_RESOURCE, "an MCP URL with a scheme and a host / %s", O.mcp_url);
    else if (!res || !canon(res, have, sizeof have) || strcmp(have, want) != 0)
        rc = fail(S_RESOURCE, "resource equal to the MCP URL %s / %s", want, res ? res : "no resource member");
    else if (!iss || !iss[0])
        rc = fail(S_RESOURCE, "authorization_servers with a first entry / none");
    else if (strlen(iss) >= sizeof S.issuer)
        rc = fail(S_RESOURCE, "an issuer that fits / %zu bytes", strlen(iss));
    else {
        strcpy(S.issuer, iss);
        snprintf(S.resource, sizeof S.resource, "%s", have);
        const fcj *sc = fcj_get(d, "scopes_supported");
        S.prm_scopes[0] = 0;
        for (size_t i = 0; i < fcj_len(sc); i++) {
            const char *e = fcj_str(fcj_at(sc, i));
            size_t used = strlen(S.prm_scopes);
            if (e && used + strlen(e) + 2 < sizeof S.prm_scopes) snprintf(S.prm_scopes + used, sizeof S.prm_scopes - used, "%s%s", used ? " " : "", e);
        }
        say("ok resource: %s names issuer %s, scopes_supported [%s]", res, S.issuer, S.prm_scopes);
    }
    fcj_free(d);
    return rc;
}

/* 3. The authorization server metadata (RFC 8414), at the inserted location first, then as Claude falls back. */
static int step_asmeta(void) {
    if (!S.issuer[0]) return fail(S_ASMETA, "an issuer from the resource step / the resource step has not run");
    char origin[URL_MAX], ipath[URL_MAX], first[URL_MAX], second[URL_MAX];
    if (!origin_of(S.issuer, origin, sizeof origin) || !path_of(S.issuer, ipath, sizeof ipath) ||
        !fmt(first, sizeof first, "%s/.well-known/oauth-authorization-server%s", origin, ipath) ||
        !fmt(second, sizeof second, "%s/.well-known/oauth-authorization-server", S.issuer))
        return fail(S_ASMETA, "an issuer URL that fits / %s", S.issuer);
    fc_resp r;
    const char *used = first;
    if (!call(S_ASMETA, "GET", first, NULL, NULL, 0, &r)) return 1;
    if (r.status != 200 && strcmp(first, second) != 0) {
        fc_resp_free(&r);
        used = second;
        if (!call(S_ASMETA, "GET", second, NULL, NULL, 0, &r)) return 1;
    }
    fcj *d = json_doc(S_ASMETA, used, &r, 200);
    fc_resp_free(&r);
    if (!d) return 1;
    int rc = 0;
    const char *iss = fcj_get_str(d, "issuer");
    const char *ep[4] = { fcj_get_str(d, "authorization_endpoint"), fcj_get_str(d, "token_endpoint"), fcj_get_str(d, "registration_endpoint"), fcj_get_str(d, "revocation_endpoint") };
    static const char *const EPN[4] = { "authorization_endpoint", "token_endpoint", "registration_endpoint", "revocation_endpoint" };
    bool iss_flag = false;
    fcj_bool(fcj_get(d, "authorization_response_iss_parameter_supported"), &iss_flag);
    if (!iss || strcmp(iss, S.issuer) != 0) rc = fail(S_ASMETA, "issuer %s / %s", S.issuer, iss ? iss : "no issuer member");
    else if (!fcj_has_str(fcj_get(d, "code_challenge_methods_supported"), "S256"))
        rc = fail(S_ASMETA, "S256 in code_challenge_methods_supported / not listed");
    for (int i = 0; rc == 0 && i < 4; i++) {
        if (!ep[i]) {
            if (i == 3) continue;   /* a server may leave out revocation; the revoke step then says so */
            rc = fail(S_ASMETA, "%s / not in the document", EPN[i]);
        } else if (has_dot_segment(ep[i])) {
            rc = fail(S_ASMETA, "%s with no . or .. segment in its path / %s", EPN[i], ep[i]);
        } else if (!inside(ep[i], S.issuer)) {
            rc = fail(S_ASMETA, "%s inside the issuer %s / %s", EPN[i], S.issuer, ep[i]);
        } else if (strlen(ep[i]) >= URL_MAX) {
            rc = fail(S_ASMETA, "%s that fits / %zu bytes", EPN[i], strlen(ep[i]));
        }
    }
    if (rc == 0) {
        snprintf(S.authz, sizeof S.authz, "%s", ep[0]);
        snprintf(S.token, sizeof S.token, "%s", ep[1]);
        snprintf(S.reg, sizeof S.reg, "%s", ep[2]);
        S.revoke[0] = 0;
        if (ep[3]) snprintf(S.revoke, sizeof S.revoke, "%s", ep[3]);
        S.offline = fcj_has_str(fcj_get(d, "scopes_supported"), "offline_access");
        S.iss_param = iss_flag;
        say("ok asmeta: %s, offline_access %s, iss in redirects %s", used, S.offline ? "advertised" : "not advertised", iss_flag ? "advertised" : "not advertised");
    }
    fcj_free(d);
    return rc;
}

/* 4. Dynamic client registration (RFC 7591), as Claude sends it. */
static int step_register(void) {
    if (!S.reg[0]) return fail(S_REGISTER, "a registration_endpoint from the asmeta step / the asmeta step has not run");
    char name[300], redir[URL_MAX * 2], body[URL_MAX * 2 + 500];
    if (fcj_quote(name, sizeof name, O.client_name) >= sizeof name || fcj_quote(redir, sizeof redir, O.redirect_uri) >= sizeof redir ||
        !fmt(body, sizeof body,
             "{\"client_name\":%s,\"redirect_uris\":[%s],\"grant_types\":[\"authorization_code\",\"refresh_token\"],"
             "\"response_types\":[\"code\"],\"token_endpoint_auth_method\":\"none\"}", name, redir))
        return fail(S_REGISTER, "a registration request that fits / too long");
    const char *hdr[] = { "Content-Type: application/json", "Accept: application/json", NULL };
    fc_resp r;
    if (!call(S_REGISTER, "POST", S.reg, hdr, body, strlen(body), &r)) return 1;
    int rc = 0;
    if (r.status != 201) {   /* RFC 7591 section 3.2.1: 201 Created, not 200 */
        char b[300];
        rc = fail(S_REGISTER, "201 from %s / %s", S.reg, got(&r, b, sizeof b));
        fc_resp_free(&r);
        return rc;
    }
    fcj *d = json_doc(S_REGISTER, S.reg, &r, 201);
    fc_resp_free(&r);
    if (!d) return 1;
    const char *id = fcj_get_str(d, "client_id");
    const char *method = fcj_get_str(d, "token_endpoint_auth_method");
    if (!id || !id[0] || strlen(id) >= sizeof S.client_id) rc = fail(S_REGISTER, "a client_id / %s", !id ? "none" : !id[0] ? "an empty one" : "one that does not fit");
    else if (!fcj_has_str(fcj_get(d, "redirect_uris"), O.redirect_uri)) rc = fail(S_REGISTER, "redirect_uris holding %s / not echoed", O.redirect_uri);
    else if (method && strcmp(method, "none") != 0) rc = fail(S_REGISTER, "token_endpoint_auth_method none / %s", method);
    else {
        strcpy(S.client_id, id);
        say("ok register: client_id %s", S.client_id);
    }
    fcj_free(d);
    return rc;
}

static void draw_text(char *out, size_t n) {
    static const char ALPHA[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for (size_t i = 0; i < n; i++) out[i] = ALPHA[rng_u32(&S.rng) & 63];
    out[n] = 0;
}

static bool cookie_header(char *out, size_t cap) {
    out[0] = 0;
    if (!S.n_cookie) return true;
    size_t n = (size_t)snprintf(out, cap, "Cookie: ");
    for (int i = 0; i < S.n_cookie; i++) {
        if (n + strlen(S.cookie[i]) + 3 > cap) return false;
        n += (size_t)snprintf(out + n, cap - n, "%s%s", i ? "; " : "", S.cookie[i]);
    }
    return true;
}

/* 5. The authorization request: PKCE S256, state, scope, resource. The answer is the login page. */
static int step_authorize(void) {
    if (!S.authz[0] || !S.client_id[0]) return fail(S_AUTHORIZE, "an authorization endpoint and a client_id / the earlier steps have not run");
    draw_text(S.verifier, 43);
    draw_text(S.state, 22);
    uint8_t dg[SHA256_DIGEST_LEN];
    sha256(S.verifier, strlen(S.verifier), dg);
    if (b64url_encode(dg, sizeof dg, S.challenge, sizeof S.challenge) < 0) return fail(S_AUTHORIZE, "a challenge that fits / internal");
    /* The scope Claude asks for: the challenge's, else the resource document's, and offline_access when advertised. */
    const char *base = S.have_challenge_scope ? S.challenge_scope : S.prm_scopes;
    if (!fmt(S.scope_sent, sizeof S.scope_sent, "%s%s%s", base, S.offline && base[0] ? " " : "", S.offline ? "offline_access" : ""))
        return fail(S_AUTHORIZE, "a scope that fits / too long");
    fc_buf q = { 0 };
    fc_form_add(&q, "response_type", "code");
    fc_form_add(&q, "client_id", S.client_id);
    fc_form_add(&q, "redirect_uri", O.redirect_uri);
    fc_form_add(&q, "code_challenge", S.challenge);
    fc_form_add(&q, "code_challenge_method", "S256");
    fc_form_add(&q, "state", S.state);
    if (S.scope_sent[0]) fc_form_add(&q, "scope", S.scope_sent);
    fc_form_add(&q, "resource", S.resource[0] ? S.resource : O.mcp_url);
    char url[URL_MAX * 2], ck[1500];
    if (!q.p || !cookie_header(ck, sizeof ck) || !fmt(url, sizeof url, "%s%c%s", S.authz, strchr(S.authz, '?') ? '&' : '?', q.p)) {
        fc_buf_free(&q);
        return fail(S_AUTHORIZE, "an authorization URL that fits / too long");
    }
    fc_buf_free(&q);
    const char *hdr[] = { "Accept: text/html", ck[0] ? ck : NULL, NULL };
    fc_resp r;
    if (!call(S_AUTHORIZE, "GET", url, hdr, NULL, 0, &r)) return 1;
    jar_take(&r);
    int rc = 0;
    char b[300];
    if (r.status != 200) {
        char loc[600] = "";
        fc_header(&r, "Location", loc, sizeof loc);
        rc = fail(S_AUTHORIZE, "200 and the login page / %s %s", got(&r, b, sizeof b), loc);
    } else {
        free(S.pg);
        S.pg = calloc(1, sizeof *S.pg);
        if (!S.pg) return fail(S_AUTHORIZE, "memory / none");
        parse_page(fc_buf_cstr(&r.body), S.pg);
        if (!S.pg->form) rc = fail(S_AUTHORIZE, "a page with a post form / %s", got(&r, b, sizeof b));
        else if (S.pg->bad) rc = fail(S_AUTHORIZE, "a login page of ordinary size / a tag, a value or the field count is over what is read");
        else if (S.pg->has_script) rc = fail(S_AUTHORIZE, "a login page with no script (the CSP forbids it) / a script tag");
        else {
            snprintf(S.page_url, sizeof S.page_url, "%s", url);
            say("ok authorize: state %s, login page with %d hidden fields, form action %s", S.state, S.pg->n_in, S.pg->action);
        }
    }
    fc_resp_free(&r);
    return rc;
}

/* The page's form action as the browser would resolve it, and the check that it stays inside the issuer. */
static bool form_target(step_id s, const char *page_url, char *out, size_t cap) {
    if (!resolve(page_url, S.pg->action, out, cap)) {
        fail(s, "a form action that resolves to an http URL / %s", S.pg->action);
        return false;
    }
    if (has_dot_segment(out)) {
        fail(s, "a form action with no . or .. segment in its path / %s", out);
        return false;
    }
    if (!inside(out, S.issuer)) {
        fail(s, "a form action inside the issuer %s / %s", S.issuer, out);
        return false;
    }
    return true;
}

/* A post of the page's form the way a browser sends it. */
static bool post_form(step_id s, fc_buf *form, fc_resp *r) {
    char target[URL_MAX], origin[URL_MAX], ohdr[URL_MAX + 16], ck[1500];
    if (!form_target(s, S.page_url, target, sizeof target)) return false;
    if (!origin_of(S.issuer, origin, sizeof origin) || !fmt(ohdr, sizeof ohdr, "Origin: %s", origin) || !cookie_header(ck, sizeof ck)) {
        fail(s, "an origin that fits / %s", S.issuer);
        return false;
    }
    const char *hdr[] = { "Content-Type: application/x-www-form-urlencoded", ohdr, "Accept: text/html", ck[0] ? ck : NULL, NULL };
    if (!call(s, "POST", target, hdr, form->p, form->len, r)) return false;
    jar_take(r);
    snprintf(S.post_url, sizeof S.post_url, "%s", target);
    return true;
}

static void add_hidden(fc_buf *f) {
    for (int i = 0; i < S.pg->n_in; i++) fc_form_add(f, S.pg->in[i].name, S.pg->in[i].value);
}

/* 6. The person's sign-in: the username, the password and the sign-in button, hidden fields as the page gave them. */
static int step_login(void) {
    if (!S.pg || !S.pg->form) return fail(S_LOGIN, "a login page from the authorize step / the authorize step has not run");
    fc_buf f = { 0 };
    add_hidden(&f);
    fc_form_add(&f, "username", O.user);
    fc_form_add(&f, "password", O.password);
    fc_form_add(&f, "step", "login");
    fc_resp r;
    bool sent = post_form(S_LOGIN, &f, &r);
    fc_buf_free(&f);
    if (!sent) return 1;
    int rc = 0;
    char b[300];
    page *np = calloc(1, sizeof *np);
    if (!np) { fc_resp_free(&r); return fail(S_LOGIN, "memory / none"); }
    parse_page(fc_buf_cstr(&r.body), np);
    if (r.status != 200 || !np->allow_button) {
        rc = fail(S_LOGIN, "200 and the consent page / %s%s%s", got(&r, b, sizeof b), np->error[0] ? " page error: " : "", np->error);
        free(np);
    } else if (np->bad || np->has_script) {
        rc = fail(S_LOGIN, "a consent page of ordinary size with no script / %s", np->bad ? "a value over what is read" : "a script tag");
        free(np);
    } else {
        free(S.pg);
        S.pg = np;
        snprintf(S.page_url, sizeof S.page_url, "%s", S.post_url);   /* the consent page came from the login post's URL */
        say("ok login: signed in as %s, consent page with %d hidden fields", O.user, np->n_in);
    }
    fc_resp_free(&r);
    return rc;
}

/* 7. The consent decision. The answer is a redirect to the redirect URI, which is not followed. */
static int step_consent(void) {
    if (!S.pg || !S.pg->allow_button) return fail(S_CONSENT, "a consent page from the login step / the login step has not run");
    fc_buf f = { 0 };
    add_hidden(&f);
    fc_form_add(&f, "decision", O.deny ? "deny" : "allow");
    fc_resp r;
    bool sent = post_form(S_CONSENT, &f, &r);
    fc_buf_free(&f);
    if (!sent) return 1;
    int rc = 0;
    char b[300];
    if ((r.status != 302 && r.status != 303) || !fc_header(&r, "Location", S.location, sizeof S.location)) {
        rc = fail(S_CONSENT, "302 or 303 to the redirect URI / %s", got(&r, b, sizeof b));
    } else {
        const char *qs = strchr(S.location, '?');
        size_t base = qs ? (size_t)(qs - S.location) : strlen(S.location);
        char err[200], st[64], iss[URL_MAX];
        if (base != strlen(O.redirect_uri) || strncmp(S.location, O.redirect_uri, base) != 0) {
            rc = fail(S_CONSENT, "a redirect to %s / %s", O.redirect_uri, S.location);
        } else if (O.deny) {
            if (!qs || !qparam(qs + 1, "error", err, sizeof err) || strcmp(err, "access_denied") != 0)
                rc = fail(S_CONSENT, "error=access_denied after Deny / %s", S.location);
            else if (!qparam(qs + 1, "state", st, sizeof st) || strcmp(st, S.state) != 0)
                rc = fail(S_CONSENT, "the same state on the denial / %s", st);
            else if ((S.iss_param && !qparam(qs + 1, "iss", iss, sizeof iss)) || (qparam(qs + 1, "iss", iss, sizeof iss) && strcmp(iss, S.issuer) != 0)) {
                /* RFC 9207 section 2: an error response carries iss too, and an iss that is there must be the issuer's. */
                rc = fail(S_CONSENT, "iss %s on the denial (RFC 9207) / %s", S.issuer, qparam(qs + 1, "iss", iss, sizeof iss) ? iss : "none");
            } else {
                say("ok consent: Deny came back as error=access_denied with the same state");
                rc = fail(S_CONSENT, "a code (Allow) / the person denied, so there is none");
            }
        } else if (qs && qparam(qs + 1, "error", err, sizeof err)) {
            rc = fail(S_CONSENT, "a redirect with a code after Allow / error=%s", err);
        } else {
            say("ok consent: Allow answered %d to the redirect URI", r.status);
        }
    }
    fc_resp_free(&r);
    return rc;
}

/* 8. The redirect's code, state and iss. */
static int step_code(void) {
    if (!S.location[0]) return fail(S_CODE, "a redirect from the consent step / the consent step has not run");
    const char *qs = strchr(S.location, '?');
    char st[64], iss[URL_MAX];
    if (!qs || !qparam(qs + 1, "code", S.code, sizeof S.code) || !S.code[0]) return fail(S_CODE, "code in the redirect / %s", S.location);
    if (!qparam(qs + 1, "state", st, sizeof st) || strcmp(st, S.state) != 0)
        return fail(S_CODE, "state %s in the redirect / %s", S.state, st);
    bool have_iss = qparam(qs + 1, "iss", iss, sizeof iss);
    if (S.iss_param && !have_iss) return fail(S_CODE, "iss in the redirect (RFC 9207, advertised) / none");
    if (have_iss && strcmp(iss, S.issuer) != 0) return fail(S_CODE, "iss %s / %s", S.issuer, iss);
    say("ok code: a code of %zu bytes, the same state, iss %s", strlen(S.code), have_iss ? "matches" : "not sent");
    return 0;
}

/* Does a Cache-Control header of the answer list the directive no-store (a whole token of the comma list)? */
static bool has_no_store(const fc_resp *r) {
    char v[300];
    for (int i = 0; fc_header_nth(r, "Cache-Control", i, v, sizeof v); i++) {
        for (const char *p = v; *p;) {
            p += strspn(p, " \t,");
            size_t n = strcspn(p, " \t,");
            if (n == 8 && strncasecmp(p, "no-store", 8) == 0) return true;
            p += n;
        }
    }
    return false;
}

/* The tokens of a token endpoint answer: Bearer, an access token, expires_in, and (when asked) a refresh token and scope. */
static int take_tokens(step_id s, const fc_resp *r, bool need_refresh, char *access, size_t acap, char *refresh, size_t rcap) {
    if (!has_no_store(r)) {
        char b[300];
        return fail(s, "Cache-Control: no-store on a token response (RFC 6749 section 5.1) / %s", got(r, b, sizeof b));
    }
    fcj *d = json_doc(s, S.token, r, 200);
    if (!d) return 1;
    int rc = 0;
    const char *type = fcj_get_str(d, "token_type"), *at = fcj_get_str(d, "access_token"), *rt = fcj_get_str(d, "refresh_token");
    const char *sc = fcj_get_str(d, "scope");
    int64_t exp = 0;
    if (!type || strcasecmp(type, "Bearer") != 0) rc = fail(s, "token_type Bearer / %s", type ? type : "none");
    else if (!at || !at[0] || strlen(at) >= acap) rc = fail(s, "an access_token / %s", at ? "one that does not fit" : "none");
    else if (!fcj_int(fcj_get(d, "expires_in"), &exp) || exp <= 0) rc = fail(s, "expires_in a positive integer / %s", fcj_get(d, "expires_in") ? "another value" : "none");
    else if (need_refresh && (!rt || !rt[0] || strlen(rt) >= rcap)) rc = fail(s, "a refresh_token / %s", rt ? "one that does not fit" : "none");
    else if (!sc || !sc[0] || strlen(sc) >= sizeof S.granted) rc = fail(s, "a scope / %s", !sc ? "none" : !sc[0] ? "an empty one" : "one that does not fit");
    else {
        strcpy(access, at);
        if (rt) strcpy(refresh, rt);
        snprintf(S.granted, sizeof S.granted, "%s", sc);
    }
    fcj_free(d);
    return rc;
}

/* 9. The code exchange. */
static int step_token(void) {
    if (!S.code[0] || !S.token[0]) return fail(S_TOKEN, "a code from the code step / the code step has not run");
    fc_buf f = { 0 };
    fc_form_add(&f, "grant_type", "authorization_code");
    fc_form_add(&f, "code", S.code);
    fc_form_add(&f, "redirect_uri", O.redirect_uri);
    fc_form_add(&f, "client_id", S.client_id);
    fc_form_add(&f, "code_verifier", S.verifier);
    fc_form_add(&f, "resource", S.resource[0] ? S.resource : O.mcp_url);
    const char *hdr[] = { "Content-Type: application/x-www-form-urlencoded", "Accept: application/json", NULL };
    fc_resp r;
    bool sent = call(S_TOKEN, "POST", S.token, hdr, f.p, f.len, &r);
    fc_buf_free(&f);
    if (!sent) return 1;
    char b[300];
    int rc;
    if (r.status != 200) rc = fail(S_TOKEN, "200 from %s / %s", S.token, got(&r, b, sizeof b));
    else rc = take_tokens(S_TOKEN, &r, true, S.access, sizeof S.access, S.refresh, sizeof S.refresh);
    fc_resp_free(&r);
    if (rc == 0) {
        S.refresh_dead = false;
        say("ok token: Bearer, scope \"%s\", a refresh token", S.granted);
    }
    return rc;
}

/* ---- the MCP endpoint ---- */

/* Is d the JSON-RPC response to request `id`? A notification (no id) and a request of the server's own (it has a
 * method) are not. */
static bool is_response(const fcj *d, int64_t id) {
    int64_t got_id;
    return fcj_kind_of(d) == FCJ_OBJ && !fcj_get(d, "method") && fcj_int(fcj_get(d, "id"), &got_id) && got_id == id;
}

/* The response to `id` in an event stream (the WHATWG SSE rules): an event is its `data:` lines joined with a newline,
 * ended by a blank line; comments and the other fields are skipped; an event cut off by the end of the stream is
 * dropped. The first event that is the response wins. NULL when there is none. */
static fcj *sse_response(const char *text, size_t n, int64_t id) {
    fc_buf data = { 0 };
    bool pending = false;
    fcj *found = NULL;
    for (size_t i = 0; i <= n && !found;) {
        size_t e = i;
        while (e < n && text[e] != '\r' && text[e] != '\n') e++;
        if (i == n) break;
        if (e == i) {   /* a blank line ends the event */
            if (pending) {
                char err[120];
                fcj *d = fcj_parse(fc_buf_cstr(&data), data.len, err, sizeof err);
                if (d && is_response(d, id)) found = d;
                else fcj_free(d);
            }
            data.len = 0;
            pending = false;
        } else if (strncmp(text + i, "data:", 5) == 0) {
            const char *v = text + i + 5 + (text[i + 5] == ' ');
            if (pending) fc_buf_add(&data, "\n", 1);
            fc_buf_add(&data, v, (size_t)(text + e - v));
            pending = true;
        }
        /* One terminator: CRLF, a lone CR or a lone LF. */
        i = e;
        if (i < n && text[i] == '\r' && i + 1 < n && text[i + 1] == '\n') i++;
        if (i < n) i++;
    }
    fc_buf_free(&data);
    return found;
}

/* The JSON of a JSON-RPC answer: the body, or the event of an event stream that answers request `id`. */
static fcj *rpc_doc(step_id s, const char *what, const fc_resp *r, int64_t id) {
    char ct[120] = "", b[300], err[120];
    fc_header(r, "Content-Type", ct, sizeof ct);
    const char *text = r->body.p ? r->body.p : "";
    fcj *d;
    if (ci_contains(ct, "text/event-stream")) {
        d = sse_response(text, r->body.len, id);
        if (!d) {
            fail(s, "an event answering %s with id %lld in the event stream / %s", what, (long long)id, got(r, b, sizeof b));
            return NULL;
        }
    } else {
        d = fcj_parse(text, r->body.len, err, sizeof err);
    }
    if (!d || fcj_kind_of(d) != FCJ_OBJ) {
        fail(s, "a JSON-RPC answer to %s / %s", what, got(r, b, sizeof b));
        fcj_free(d);
        return NULL;
    }
    int64_t got_id = -1;
    const char *ver = fcj_get_str(d, "jsonrpc");
    if (!ver || strcmp(ver, "2.0") != 0 || !fcj_int(fcj_get(d, "id"), &got_id) || got_id != id) {
        fail(s, "jsonrpc 2.0 and id %lld in the answer to %s / %s", (long long)id, what, got(r, b, sizeof b));
        fcj_free(d);
        return NULL;
    }
    if (fcj_get(d, "error")) {
        fail(s, "a result for %s / a JSON-RPC error: %s", what, got(r, b, sizeof b));
        fcj_free(d);
        return NULL;
    }
    if (!fcj_get(d, "result")) {
        fail(s, "a result for %s / none: %s", what, got(r, b, sizeof b));
        fcj_free(d);
        return NULL;
    }
    return d;
}

/* One call to the MCP endpoint with the token, as Claude sends it. */
static bool mcp_post(step_id s, const char *access, const char *body, fc_resp *r) {
    char auth[2200], ver[64], sid[160];
    if (!fmt(auth, sizeof auth, "Authorization: Bearer %s", access)) {
        fail(s, "a token that fits / too long");
        return false;
    }
    fmt(ver, sizeof ver, "MCP-Protocol-Version: %s", S.proto);
    fmt(sid, sizeof sid, "Mcp-Session-Id: %s", S.session_id);
    const char *hdr[] = { "Content-Type: application/json", "Accept: application/json, text/event-stream", auth, S.proto[0] ? ver : NULL,
                          S.session_id[0] ? sid : NULL, NULL };
    /* A NULL inside the list ends it, so the optional headers are packed to the front. */
    const char *packed[8];
    int k = 0;
    for (int i = 0; hdr[i] || i < 5; i++)
        if (hdr[i]) packed[k++] = hdr[i];
    packed[k] = NULL;
    return call(s, "POST", O.mcp_url, packed, body, strlen(body), r);
}

static void one_line(char *s) {
    for (; *s; s++)
        if (*s == '\n' || *s == '\r' || *s == '\t') *s = ' ';
}

/* 10. The connector's session at the MCP endpoint: initialize, initialized, tools/list, and each --call. */
static int step_mcp(void) {
    if (!S.access[0]) return fail(S_MCP, "an access token from the token step / the token step has not run");
    fc_resp r;
    char b[300];
    S.proto[0] = 0;
    S.session_id[0] = 0;
    if (!mcp_post(S_MCP, S.access, INIT_BODY, &r)) return 1;
    if (r.status != 200) { int rc = fail(S_MCP, "200 for initialize with the token / %s", got(&r, b, sizeof b)); fc_resp_free(&r); return rc; }
    fcj *d = rpc_doc(S_MCP, "initialize", &r, 1);
    if (!d) { fc_resp_free(&r); return 1; }
    const fcj *res = fcj_get(d, "result");
    const char *pv = fcj_get_str(res, "protocolVersion"), *srv = fcj_get_str(fcj_get(res, "serverInfo"), "name");
    int rc = 0;
    if (!pv || !pv[0] || strlen(pv) >= sizeof S.proto) rc = fail(S_MCP, "result.protocolVersion in initialize / none");
    else {
        strcpy(S.proto, pv);
        if (!fc_header(&r, "Mcp-Session-Id", S.session_id, sizeof S.session_id)) S.session_id[0] = 0;
        say("ok mcp: initialize, protocol %s, server %s", pv, srv ? srv : "(unnamed)");
    }
    fcj_free(d);
    fc_resp_free(&r);
    if (rc) return rc;

    if (!mcp_post(S_MCP, S.access, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}", &r)) return 1;
    if (r.status != 202) { rc = fail(S_MCP, "202 for notifications/initialized / %s", got(&r, b, sizeof b)); fc_resp_free(&r); return rc; }
    fc_resp_free(&r);

    if (!mcp_post(S_MCP, S.access, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}", &r)) return 1;
    if (r.status != 200) { rc = fail(S_MCP, "200 for tools/list / %s", got(&r, b, sizeof b)); fc_resp_free(&r); return rc; }
    d = rpc_doc(S_MCP, "tools/list", &r, 2);
    fc_resp_free(&r);
    if (!d) return 1;
    const fcj *tools = fcj_get(fcj_get(d, "result"), "tools");
    char names[400] = "";
    for (size_t i = 0; i < fcj_len(tools); i++) {
        const char *nm = fcj_get_str(fcj_at(tools, i), "name");
        size_t used = strlen(names);
        if (nm && used + strlen(nm) + 3 < sizeof names) snprintf(names + used, sizeof names - used, "%s%s", used ? ", " : "", nm);
    }
    if (fcj_kind_of(tools) != FCJ_ARR) rc = fail(S_MCP, "result.tools, an array / none");
    else say("ok mcp: tools/list: %s", names[0] ? names : "(none)");
    fcj_free(d);
    if (rc) return rc;

    for (int i = 0; i < O.n_calls; i++) {
        char qn[300], body[4096];
        if (fcj_quote(qn, sizeof qn, O.call_name[i]) >= sizeof qn ||
            !fmt(body, sizeof body, "{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"tools/call\",\"params\":{\"name\":%s,\"arguments\":%s}}", 3 + i, qn, O.call_args[i]))
            return fail(S_MCP, "a tools/call that fits / too long");
        if (!mcp_post(S_MCP, S.access, body, &r)) return 1;
        if (r.status != 200) { rc = fail(S_MCP, "200 for tools/call %s / %s", O.call_name[i], got(&r, b, sizeof b)); fc_resp_free(&r); return rc; }
        d = rpc_doc(S_MCP, O.call_name[i], &r, 3 + i);
        fc_resp_free(&r);
        if (!d) return 1;
        const fcj *cr = fcj_get(d, "result");
        bool is_err = false;
        fcj_bool(fcj_get(cr, "isError"), &is_err);
        const char *text = fcj_get_str(fcj_at(fcj_get(cr, "content"), 0), "text");
        char shown[400];
        snprintf(shown, sizeof shown, "%s", text ? text : "(no text)");
        one_line(shown);
        if (is_err) rc = fail(S_MCP, "tools/call %s without isError / isError true: %s", O.call_name[i], shown);
        else say("ok mcp: call %s: %s", O.call_name[i], shown);
        fcj_free(d);
        if (rc) return rc;
    }
    return 0;
}

/* Does the MCP endpoint take this token? The status of a tools/list. */
static int mcp_status(const char *access) {
    fc_resp r;
    char err[200];
    char auth[2200], ver[64];
    if (!fmt(auth, sizeof auth, "Authorization: Bearer %s", access)) return -1;
    fmt(ver, sizeof ver, "MCP-Protocol-Version: %s", S.proto[0] ? S.proto : PROTOCOL_VERSION);
    const char *hdr[] = { "Content-Type: application/json", "Accept: application/json, text/event-stream", auth, ver, NULL };
    static const char BODY[] = "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/list\"}";
    if (!fc_http("POST", O.mcp_url, hdr, BODY, sizeof BODY - 1, TIMEOUT_MS, &r, err, sizeof err)) return -1;
    int st = r.status;
    fc_resp_free(&r);
    return st;
}

/* ---- refresh and revoke ---- */

static bool token_post(step_id s, fc_buf *f, fc_resp *r) {
    const char *hdr[] = { "Content-Type: application/x-www-form-urlencoded", "Accept: application/json", NULL };
    return call(s, "POST", S.token, hdr, f->p, f->len, r);
}

/* A refresh grant for `token`: the answer as it came. */
static bool refresh_grant(step_id s, const char *token, fc_resp *r) {
    fc_buf f = { 0 };
    fc_form_add(&f, "grant_type", "refresh_token");
    fc_form_add(&f, "refresh_token", token);
    fc_form_add(&f, "client_id", S.client_id);
    fc_form_add(&f, "resource", S.resource[0] ? S.resource : O.mcp_url);
    bool ok = token_post(s, &f, r);
    fc_buf_free(&f);
    return ok;
}

/* The refusal of a refresh token that is spent or revoked: 400 and error invalid_grant (RFC 6749 section 5.2; a 401
 * invalid_client says the client failed to authenticate, which it did not, and invalid_request says the request was
 * malformed, which it was not; docs/OAUTH.md section 8). The error code into out. */
static bool refused(const fc_resp *r, char *out, size_t cap) {
    if (r->status != 400) return false;
    char err[100];
    fcj *d = fcj_parse(r->body.p ? r->body.p : "", r->body.len, err, sizeof err);
    const char *e = fcj_get_str(d, "error");
    bool ok = e && strcmp(e, "invalid_grant") == 0 && strlen(e) < cap;
    if (ok) strcpy(out, e);
    fcj_free(d);
    return ok;
}

static int64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void sleep_ms(int64_t ms) {
    if (ms <= 0) return;
    struct timespec ts = { (time_t)(ms / 1000), (long)(ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
}

/* 11. Refresh: a new pair that works; then, once the grace of a retry is past, the spent token is refused (rotation).
 * The refusal ends the session on a server that detects reuse, so the revoke step gets a session of its own. */
static int step_refresh(void) {
    if (!S.refresh[0]) return fail(S_REFRESH, "a refresh token from the token step / the token step has not run");
    char old_refresh[sizeof S.refresh];
    snprintf(old_refresh, sizeof old_refresh, "%s", S.refresh);
    fc_resp r;
    if (!refresh_grant(S_REFRESH, old_refresh, &r)) return 1;
    int64_t spent_at = mono_ms();
    char b[300];
    if (r.status != 200) { int rc = fail(S_REFRESH, "200 for the refresh grant / %s", got(&r, b, sizeof b)); fc_resp_free(&r); return rc; }
    char new_access[sizeof S.access], new_refresh[sizeof S.refresh];
    int rc = take_tokens(S_REFRESH, &r, true, new_access, sizeof new_access, new_refresh, sizeof new_refresh);
    fc_resp_free(&r);
    if (rc) return rc;
    if (strcmp(new_refresh, old_refresh) == 0) return fail(S_REFRESH, "a rotated refresh token / the same one came back");
    int st = mcp_status(new_access);
    if (st != 200) return fail(S_REFRESH, "200 at the MCP endpoint with the new access token / %d", st);
    snprintf(S.access, sizeof S.access, "%s", new_access);
    snprintf(S.refresh, sizeof S.refresh, "%s", new_refresh);
    say("ok refresh: a new pair, and the new access token works at the MCP endpoint");

    int64_t wait = spent_at + O.grace_ms - mono_ms();
    if (wait > 0) {
        say("ok refresh: waiting %lld ms so the spent token is past its retry grace", (long long)wait);
        sleep_ms(wait);
    }
    if (!refresh_grant(S_REFRESH, old_refresh, &r)) return 1;
    char code[100];
    if (!refused(&r, code, sizeof code)) rc = fail(S_REFRESH, "the spent refresh token refused (rotation, invalid_grant) / %s", got(&r, b, sizeof b));
    else {
        say("ok refresh: the spent refresh token is refused (%s)", code);
        S.refresh_dead = true;   /* a server that treats reuse as theft has ended the session with it */
    }
    fc_resp_free(&r);
    return rc;
}

/* The authorization half of a session again (steps 5 to 9): a pair of tokens that nothing has spent. */
static int new_session(void) {
    int (*const steps[])(void) = { step_authorize, step_login, step_consent, step_code, step_token };
    S.n_cookie = 0;
    for (size_t i = 0; i < sizeof steps / sizeof steps[0]; i++) {
        int rc = steps[i]();
        if (rc) return rc;
    }
    return 0;
}

/* 12. Revoke (RFC 7009): the refresh token ends, and with it the session's access token. */
static int step_revoke(void) {
    if (!S.revoke[0]) return fail(S_REVOKE, "a revocation_endpoint in the server metadata / none");
    if (S.refresh_dead || !S.refresh[0]) {
        say("ok revoke: the refresh step spent this session, signing in again for a live one");
        int rc = new_session();
        if (rc) return rc;
    }
    char old_refresh[sizeof S.refresh];
    snprintf(old_refresh, sizeof old_refresh, "%s", S.refresh);
    fc_buf f = { 0 };
    fc_form_add(&f, "token", old_refresh);
    fc_form_add(&f, "client_id", S.client_id);
    const char *hdr[] = { "Content-Type: application/x-www-form-urlencoded", NULL };
    fc_resp r;
    bool sent = call(S_REVOKE, "POST", S.revoke, hdr, f.p, f.len, &r);
    fc_buf_free(&f);
    if (!sent) return 1;
    char b[300];
    int rc = 0;
    if (r.status != 200) rc = fail(S_REVOKE, "200 from the revocation endpoint / %s", got(&r, b, sizeof b));
    fc_resp_free(&r);
    if (rc) return rc;
    if (!refresh_grant(S_REVOKE, old_refresh, &r)) return 1;
    char code[100];
    if (!refused(&r, code, sizeof code)) rc = fail(S_REVOKE, "a refresh after the revoke refused (invalid_grant) / %s", got(&r, b, sizeof b));
    else say("ok revoke: 200, and a refresh with the revoked token is refused (%s)", code);
    fc_resp_free(&r);
    if (rc) return rc;
    int st = mcp_status(S.access);
    if (st != 401) return fail(S_REVOKE, "401 at the MCP endpoint after the revoke / %d", st);
    say("ok revoke: the access token is refused (401) at the MCP endpoint");
    return 0;
}

/* ---- the command line ---- */

static void usage(void) {
    fprintf(stderr,
            "usage: fake_claude --mcp-url URL --user NAME --password PW [--redirect-uri URI] [--client-name NAME]\n"
            "                   [--seed NAME] [--consent allow|deny] [--steps LIST] [--call NAME ARGS_JSON]...\n"
            "                   [--grace-ms N]\n"
            "  URL is http://127.0.0.1:PORT/path (loopback only). LIST is steps by name or number, comma separated,\n"
            "  a range as A-B: 1 challenge, 2 resource, 3 asmeta, 4 register, 5 authorize, 6 login, 7 consent, 8 code,\n"
            "  9 token, 10 mcp, 11 refresh, 12 revoke (default all).\n");
}

static int step_by_name(const char *s, size_t n) {
    for (int i = 0; i < N_STEPS; i++)
        if (strlen(STEP_NAME[i]) == n && strncmp(STEP_NAME[i], s, n) == 0) return i;
    int64_t v;
    if (n && num_parse_i64(s, n, 1, N_STEPS, &v)) return (int)v - 1;
    return -1;
}

static bool parse_steps(const char *list) {
    memset(O.run, 0, sizeof O.run);
    for (const char *p = list; *p;) {
        size_t n = strcspn(p, ",");
        const char *dash = memchr(p, '-', n);
        int a, b;
        if (dash) {
            a = step_by_name(p, (size_t)(dash - p));
            b = step_by_name(dash + 1, n - (size_t)(dash - p) - 1);
        } else {
            a = b = step_by_name(p, n);
        }
        if (a < 0 || b < 0 || a > b) return false;
        for (int i = a; i <= b; i++) O.run[i] = true;
        p += n;
        if (*p == ',') p++;
    }
    return true;
}

static bool parse_args(int argc, char **argv) {
    snprintf(O.redirect_uri, sizeof O.redirect_uri, "https://claude.ai/api/mcp/auth_callback");
    snprintf(O.client_name, sizeof O.client_name, "Claude");
    snprintf(O.seed, sizeof O.seed, "fake_claude");
    O.grace_ms = 10500;
    for (int i = 0; i < N_STEPS; i++) O.run[i] = true;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        bool has_val = i + 1 < argc;
        if (strcmp(a, "--mcp-url") == 0 && has_val) { if (!fmt(O.mcp_url, sizeof O.mcp_url, "%s", argv[++i])) return false; }
        else if (strcmp(a, "--user") == 0 && has_val) { if (!fmt(O.user, sizeof O.user, "%s", argv[++i])) return false; }
        else if (strcmp(a, "--password") == 0 && has_val) { if (!fmt(O.password, sizeof O.password, "%s", argv[++i])) return false; }
        else if (strcmp(a, "--redirect-uri") == 0 && has_val) { if (!fmt(O.redirect_uri, sizeof O.redirect_uri, "%s", argv[++i])) return false; }
        else if (strcmp(a, "--client-name") == 0 && has_val) { if (!fmt(O.client_name, sizeof O.client_name, "%s", argv[++i])) return false; }
        else if (strcmp(a, "--seed") == 0 && has_val) { if (!fmt(O.seed, sizeof O.seed, "%s", argv[++i])) return false; }
        else if (strcmp(a, "--consent") == 0 && has_val) {
            const char *v = argv[++i];
            if (strcmp(v, "allow") == 0) O.deny = false;
            else if (strcmp(v, "deny") == 0) O.deny = true;
            else return false;
        } else if (strcmp(a, "--steps") == 0 && has_val) { if (!parse_steps(argv[++i])) return false; }
        else if (strcmp(a, "--grace-ms") == 0 && has_val) { if (!num_parse_i64_cstr(argv[++i], 0, 600000, &O.grace_ms)) return false; }
        else if (strcmp(a, "--call") == 0 && i + 2 < argc) {
            if (O.n_calls == MAX_CALLS) return false;
            O.call_name[O.n_calls] = argv[++i];
            O.call_args[O.n_calls] = argv[++i];
            char err[100];
            fcj *v = fcj_parse(O.call_args[O.n_calls], strlen(O.call_args[O.n_calls]), err, sizeof err);
            bool obj = fcj_kind_of(v) == FCJ_OBJ;
            fcj_free(v);
            if (!obj) {
                fprintf(stderr, "fake_claude: the arguments of --call %s are not a JSON object\n", O.call_name[O.n_calls]);
                return false;
            }
            O.n_calls++;
        } else return false;
    }
    return O.mcp_url[0] && O.user[0] && O.password[0];
}

int main(int argc, char **argv) {
    if (!parse_args(argc, argv)) {
        usage();
        return 2;
    }
    fc_url u;
    char err[200];
    if (!fc_url_parse(O.mcp_url, &u, err, sizeof err)) {
        fprintf(stderr, "fake_claude: %s\n", err);
        return 2;
    }
    S.rng = fnv1a64_str(FNV64_OFFSET, O.seed);
    int (*const fn[N_STEPS])(void) = { step_challenge, step_resource, step_asmeta, step_register, step_authorize, step_login,
                                       step_consent, step_code, step_token, step_mcp, step_refresh, step_revoke };
    for (int i = 0; i < N_STEPS; i++) {
        if (!O.run[i]) continue;
        if (fn[i]() != 0) {
            free(S.pg);
            return 1;
        }
    }
    free(S.pg);
    printf("PASS\n");
    return 0;
}
