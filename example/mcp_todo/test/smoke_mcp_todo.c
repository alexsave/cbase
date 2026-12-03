// smoke_mcp_todo.c - the example MCP server end to end, the way an MCP client (Claude's connectors, the MCP SDKs)
// meets it: the real `cbase serve` binary of example/mcp_todo on a TCP port, a real SQLite file in a temporary
// directory, and nothing in this process but a client: HTTP over a socket, the person's browser steps played as
// form posts, the OAuth trip of docs/history/OAUTH_PLAN.md (discovery, registration, authorization with PKCE, login,
// consent, tokens, refresh, revocation), then the tools.
//
//   build/test/smoke_mcp_todo build/cbase
//
// ONE TEST, numbered assertions (A(n, ...)): a failure prints the number and the response that broke it.
//
//   (1)  POST /mcp with no token is 401, WWW-Authenticate Bearer with resource_metadata and no error attribute
//   (2)  the protected-resource document (the 401's URL, and the root form) and the authorization-server document:
//        issuer, resource and every endpoint are the public URL
//   (3)  POST /register: a loopback redirect gets a client_id, an evil redirect is 400 invalid_redirect_uri
//   (4)  GET /authorize with PKCE S256: the login page, its security headers, no script
//   (5)  a wrong password shows the error (401 and the page again), the right one the consent page naming the
//        client and 127.0.0.1
//   (6)  consent allow: 302 to the registered redirect with code, state and iss
//   (7)  POST /token (code, verifier, resource): the tokens; the same code again is invalid_grant and the first
//        access token stops working at /mcp (a replay revokes); a fresh code gets a new pair
//   (8)  /mcp: initialize (the client's version echoed, serverInfo), notifications/initialized (202), ping, a
//        todo added and listed, one person's list is not another's
//   (9)  refresh: a new pair; the spent token again within its 10 s grace is a retry (a new pair); past the grace it
//        is reuse and the whole session ends (checked after the other assertions, which fill the wait)
//   (10) /revoke the refresh token: 200, then /mcp with the access token is 401 and the refresh is invalid_grant
//   (11) a first-party token is 401 invalid_token at /mcp; an OAuth token is refused by a first-party route
//   (12) restart on the same database: the refresh token still works and the todos are still there
//   (13) two token requests for the same code at once: exactly one 200
//   (14) every OAuth answer carries Cache-Control: no-store
//   (15) CBASE_TRUSTED_PROXIES: the limits and the lockout follow the forwarded client; without the setting a
//        forwarded header changes nothing
//   (16) the Origin rule: a foreign Origin is 403 before any token check, a listed one is served; GET /mcp is 405
//   (17) the whole trip again with CBASE_PUBLIC_URL carrying a path (/openloops), through a proxy that strips the
//        prefix, forwards the two inserted well-known paths unchanged and refuses everything else (a root-absolute
//        URL anywhere in the flow is a 404 and a failure); the client follows only the URLs the server advertised
#include "t.h"
#include "lib_client.h"
#include "lib_proc.h"

#include "num_parse.h"
#include "util/clock.h"
#include "util/json.h"
#include "util/str.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#define A(n, cond) ((void)t_report(!!(cond), __FILE__, __LINE__, "(" #n ") " #cond))

#define OWNER      "owner"
#define GUEST      "guest"
#define PASSWORD   "correct-horse-battery-staple"
#define REDIRECT   "http://127.0.0.1:53119/callback"
#define VERIFIER   "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"   // RFC 7636 appendix B
#define CHALLENGE  "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
#define SECRET     "mcp-todo-smoke-secret-mcp-todo-smoke-secret"
#define FORM       "Content-Type: application/x-www-form-urlencoded\r\n"
#define JSONCT     "Content-Type: application/json\r\n"
#define ORIGIN_OK  "https://app.example"
#define GRACE_MS   10000

static const char *g_bin;
static char        g_dbdir[256];
static int         g_port;           // where the client connects: the server itself, or in (17) the proxy in front of it
static int         g_srv_port;       // where `cbase serve` listens
static char        g_pub[64];        // http://127.0.0.1:<port>
static tp_child    g_child;

// ---- a response, its capture, and what a failure prints -----------------------------------------------------

#define CAP_MAX 256
static struct { char path[96]; char head[1536]; } g_cap[CAP_MAX];
static int g_ncap;

static bool oauth_path(const char *path) {
    return !strncmp(path, "/register", 9) || !strncmp(path, "/authorize", 10) || !strncmp(path, "/token", 6) ||
           !strncmp(path, "/revoke", 7) || !strncmp(path, "/.well-known/oauth", 18) || !strncmp(path, "/mcp", 4);
}

// One request. Every answer of an OAuth route (and /mcp's own, which cb_oauth_require writes) is kept for (14).
static int rq(const char *method, const char *path, const char *headers, const char *body, tc_response *r) {
    memset(r, 0, sizeof *r);
    if (tc_http(g_port, method, path, headers, body, body ? strlen(body) : 0, r) != 0) {
        fprintf(stderr, "request failed: %s %s\n", method, path);
        return -1;
    }
    // A 200 or 202 of /mcp is the app's own answer, not an OAuth one; only the refusals are the platform's.
    bool mcp_ok = !strncmp(path, "/mcp", 4) && r->status != 401 && r->status != 403;
    if (oauth_path(path) && !mcp_ok && g_ncap < CAP_MAX) {
        snprintf(g_cap[g_ncap].path, sizeof g_cap[0].path, "%s %s", method, path);
        snprintf(g_cap[g_ncap].head, sizeof g_cap[0].head, "%s", r->head.p ? cb_buf_cstr(&r->head) : "");
        g_ncap++;
    }
    return r->status;
}

static const char *body_of(const tc_response *r) { return r->body.p ? cb_buf_cstr(&r->body) : ""; }

static void dump(const char *what, const tc_response *r) {
    fprintf(stderr, "---- %s: status %d\n%s\n%.1500s\n----\n", what, r->status, r->head.p ? cb_buf_cstr(&r->head) : "", body_of(r));
}

// The status is `want`; when it is not, the response is printed.
static bool status_is(const char *what, const tc_response *r, int want) {
    bool ok = r->status == want;
    if (!ok) dump(what, r);
    return ok;
}
#define A_STATUS(n, r, want) ((void)t_report(status_is("(" #n ") " #want, &(r), (want)), __FILE__, __LINE__, "(" #n ") status of " #r " is " #want))

static bool header_has(const tc_response *r, const char *name, const char *needle) {
    char v[1500];
    return tc_header(r, name, v, sizeof v) && strstr(v, needle) != NULL;
}
static bool header_is(const tc_response *r, const char *name, const char *want) {
    char v[1500];
    return tc_header(r, name, v, sizeof v) && strcmp(v, want) == 0;
}
static bool body_has(const tc_response *r, const char *s) { return strstr(body_of(r), s) != NULL; }

// A string member of the JSON body, or "".
static const char *jstr(const tc_response *r, const char *path, char *out, size_t cap) {
    out[0] = 0;
    cb_json_get_str(body_of(r), r->body.len, path, out, cap);
    return out;
}
static bool jis(const tc_response *r, const char *path, const char *want) {
    char v[2200];
    return cb_json_get_str(body_of(r), r->body.len, path, v, sizeof v) && strcmp(v, want) == 0;
}

// ---- forms and pages -----------------------------------------------------------------------------------------

typedef struct { cb_buf b; } form;
static void f_init(form *f) { cb_buf_init(&f->b); }
static void f_add(form *f, const char *k, const char *v) {
    static const char HEX[] = "0123456789ABCDEF";
    if (f->b.len) cb_buf_putc(&f->b, '&');
    cb_buf_puts(&f->b, k);
    cb_buf_putc(&f->b, '=');
    for (const char *p = v; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~')
            cb_buf_putc(&f->b, (char)c);
        else {
            cb_buf_putc(&f->b, '%');
            cb_buf_putc(&f->b, HEX[c >> 4]);
            cb_buf_putc(&f->b, HEX[c & 15]);
        }
    }
}
static const char *f_str(form *f) { return cb_buf_cstr(&f->b); }
static void f_free(form *f) { cb_buf_free(&f->b); }

static void unescape(const char *raw, char *dec, size_t cap) {
    size_t n = 0;
    for (const char *p = raw; *p && n < cap - 1;) {
        if (strncmp(p, "&amp;", 5) == 0) { dec[n++] = '&'; p += 5; }
        else if (strncmp(p, "&lt;", 4) == 0) { dec[n++] = '<'; p += 4; }
        else if (strncmp(p, "&gt;", 4) == 0) { dec[n++] = '>'; p += 4; }
        else if (strncmp(p, "&quot;", 6) == 0) { dec[n++] = '"'; p += 6; }
        else if (strncmp(p, "&#39;", 5) == 0) { dec[n++] = '\''; p += 5; }
        else dec[n++] = *p++;
    }
    dec[n] = 0;
}

static void hidden_of(const tc_response *r, const char *name, char *out, size_t cap) {
    char key[96];
    snprintf(key, sizeof key, "<input type=\"hidden\" name=\"%s\" value=\"", name);
    out[0] = 0;
    const char *p = strstr(body_of(r), key);
    if (!p) return;
    p += strlen(key);
    size_t n = strcspn(p, "\"");
    char raw[1100];
    if (n >= sizeof raw) n = sizeof raw - 1;
    memcpy(raw, p, n);
    raw[n] = 0;
    unescape(raw, out, cap);
}

// A parameter of the Location header's query, percent-decoded, or "".
static void loc_param(const tc_response *r, const char *name, char *out, size_t cap) {
    char loc[2048];
    out[0] = 0;
    if (!tc_header(r, "Location", loc, sizeof loc)) return;
    const char *q = strchr(loc, '?');
    if (!q) return;
    size_t nl = strlen(name);
    for (q++; *q;) {
        size_t n = strcspn(q, "&");
        if (n > nl && memcmp(q, name, nl) == 0 && q[nl] == '=') {
            if (cb_url_decode(q + nl + 1, n - nl - 1, out, cap, false) < 0) out[0] = 0;
            return;
        }
        q += n + (q[n] == '&');
    }
}

// ---- the server ---------------------------------------------------------------------------------------------

static int free_port(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int port = -1;
    socklen_t n = sizeof a;
    if (s >= 0 && bind(s, (struct sockaddr *)&a, sizeof a) == 0 && getsockname(s, (struct sockaddr *)&a, &n) == 0) port = ntohs(a.sin_port);
    if (s >= 0) close(s);
    return port;
}

// Starts `cbase serve` on g_port with a database in g_dbdir. extra: one more "NAME=value", or NULL.
static void server_start(const char *extra) {
    static char listen_e[64], pub_e[96], db_e[300];
    snprintf(listen_e, sizeof listen_e, "CBASE_LISTEN=127.0.0.1:%d", g_srv_port);
    snprintf(pub_e, sizeof pub_e, "CBASE_PUBLIC_URL=%s", g_pub);
    snprintf(db_e, sizeof db_e, "CBASE_DB=%s/todo.sqlite", g_dbdir);
    char *env[10];
    int n = 0;
    env[n++] = "CBASE_DEV=1";
    env[n++] = listen_e;
    env[n++] = pub_e;
    env[n++] = db_e;
    env[n++] = "CBASE_JWT_SECRET=" SECRET;
    env[n++] = "MCP_TODO_ALLOWED_ORIGINS=" ORIGIN_OK;
    env[n++] = "CBASE_LOG_LEVEL=info";
    if (extra) env[n++] = (char *)extra;
    env[n] = NULL;
    char *argv[] = { (char *)g_bin, "serve", NULL };
    memset(&g_child, 0, sizeof g_child);
    A(0, tp_start(&g_child, argv, env) == 0);
    char line[512] = "";
    A(0, tp_wait_line(&g_child, "listening on", 20000, line, sizeof line) == 0);
}

static void server_stop(void) { A(0, tp_stop(&g_child, SIGTERM, 15000) == 0); }

// ---- the account wire (client/include/cbase/auth_wire.h) ------------------------------------------------------

typedef struct {
    char access[2200];
    char refresh[80];
} first_party;

// POST /v1/auth/<what> with [1][kind] str8 name, str8 password; the session on 200.
static int wire_session(const char *what, int kind, const char *name, const char *password, first_party *out) {
    uint8_t b[256];
    size_t n = 0;
    b[n++] = 1;
    b[n++] = (uint8_t)kind;
    b[n++] = (uint8_t)strlen(name);
    memcpy(b + n, name, strlen(name)); n += strlen(name);
    b[n++] = (uint8_t)strlen(password);
    memcpy(b + n, password, strlen(password)); n += strlen(password);
    char path[64];
    snprintf(path, sizeof path, "/v1/auth/%s", what);
    tc_response r;
    memset(&r, 0, sizeof r);
    int st = -1;
    if (tc_http(g_srv_port, "POST", path, "Content-Type: application/octet-stream\r\n", b, n, &r) == 0) st = r.status;
    if (st == 200 && out && r.body.len > 4) {
        const uint8_t *p = r.body.p;
        size_t al = (size_t)p[2] | ((size_t)p[3] << 8);
        if (4 + al + 1 <= r.body.len && al < sizeof out->access) {
            memcpy(out->access, p + 4, al);
            out->access[al] = 0;
            size_t rl = p[4 + al];
            if (4 + al + 1 + rl <= r.body.len && rl < sizeof out->refresh) {
                memcpy(out->refresh, p + 4 + al + 1, rl);
                out->refresh[rl] = 0;
            }
        }
    }
    if (st != 200) dump(what, &r);
    tc_response_free(&r);
    return st;
}

// ---- the OAuth trip ----------------------------------------------------------------------------------------

#define N_FIELDS 8
static const char *const FIELD_KEYS[N_FIELDS] = { "response_type", "client_id", "redirect_uri", "code_challenge", "code_challenge_method",
                                                  "resource", "scope", "state" };
typedef struct {
    char client_id[64];
    char fields[N_FIELDS][1100];   // the request fields of the last page, as the page carried them
    char csrf[128];
    char user[64];
    char code[64];
    char state[64];
    char access[2200], refresh[80];
} flow;

// The authorization request a client sends: GET /authorize?...
static int authorize_get(flow *fl, const char *state, tc_response *r) {
    form f;
    f_init(&f);
    char resource[96];
    snprintf(resource, sizeof resource, "%s/mcp", g_pub);
    f_add(&f, "response_type", "code");
    f_add(&f, "client_id", fl->client_id);
    f_add(&f, "redirect_uri", REDIRECT);
    f_add(&f, "code_challenge", CHALLENGE);
    f_add(&f, "code_challenge_method", "S256");
    f_add(&f, "scope", "mcp");
    f_add(&f, "resource", resource);
    f_add(&f, "state", state);
    snprintf(fl->state, sizeof fl->state, "%s", state);
    char path[1500];
    snprintf(path, sizeof path, "/authorize?%s", f_str(&f));
    f_free(&f);
    return rq("GET", path, NULL, NULL, r);
}

static void take_page(flow *fl, const tc_response *r) {
    hidden_of(r, "csrf", fl->csrf, sizeof fl->csrf);
    hidden_of(r, "user", fl->user, sizeof fl->user);
    for (int i = 0; i < N_FIELDS; i++) hidden_of(r, FIELD_KEYS[i], fl->fields[i], sizeof fl->fields[i]);
}

static int post_step(flow *fl, const char *step, const char *username, const char *password, const char *decision,
                     const char *extra_headers, tc_response *r) {
    form f;
    f_init(&f);
    for (int i = 0; i < N_FIELDS; i++) f_add(&f, FIELD_KEYS[i], fl->fields[i]);
    f_add(&f, "csrf", fl->csrf);
    if (username) f_add(&f, "username", username);
    if (password) f_add(&f, "password", password);
    f_add(&f, "step", step);
    if (decision) {
        f_add(&f, "user", fl->user);
        f_add(&f, "decision", decision);
    }
    char hdr[400];
    snprintf(hdr, sizeof hdr, FORM "%s", extra_headers ? extra_headers : "");
    int st = rq("POST", "/authorize", hdr, f_str(&f), r);
    f_free(&f);
    return st;
}

// register a client; its id into fl->client_id.
static void register_client(flow *fl, const char *redirect, int want) {
    char body[400];
    snprintf(body, sizeof body,
             "{\"redirect_uris\":[\"%s\"],\"client_name\":\"Test MCP Client\",\"token_endpoint_auth_method\":\"none\","
             "\"grant_types\":[\"authorization_code\",\"refresh_token\"],\"response_types\":[\"code\"]}", redirect);
    tc_response r;
    int st = rq("POST", "/register", JSONCT, body, &r);
    A(3, st == want);
    if (st != want) dump("register", &r);
    if (st == 201) jstr(&r, "client_id", fl->client_id, sizeof fl->client_id);
    tc_response_free(&r);
}

// Authorize, log in as `user`, allow: the code into fl->code. Returns false when a step did not go as a person's does.
static bool get_code(flow *fl, const char *user, const char *state) {
    tc_response r;
    bool ok = true;
    if (authorize_get(fl, state, &r) != 200) { dump("authorize", &r); ok = false; }
    take_page(fl, &r);
    tc_response_free(&r);
    if (ok && post_step(fl, "login", user, PASSWORD, NULL, NULL, &r) != 200) { dump("login", &r); ok = false; }
    if (ok) take_page(fl, &r);
    tc_response_free(&r);
    if (ok && post_step(fl, "consent", NULL, NULL, "allow", NULL, &r) != 302) { dump("consent", &r); ok = false; }
    if (ok) loc_param(&r, "code", fl->code, sizeof fl->code);
    tc_response_free(&r);
    return ok && strlen(fl->code) == 43;
}

static void token_form_to(const flow *fl, const char *verifier, const char *redirect, form *f);
static void token_form(const flow *fl, const char *verifier, form *f) { token_form_to(fl, verifier, REDIRECT, f); }
static void token_form_to(const flow *fl, const char *verifier, const char *redirect, form *f) {
    char resource[96];
    snprintf(resource, sizeof resource, "%s/mcp", g_pub);
    f_init(f);
    f_add(f, "grant_type", "authorization_code");
    f_add(f, "code", fl->code);
    f_add(f, "redirect_uri", redirect);
    f_add(f, "code_verifier", verifier);
    f_add(f, "client_id", fl->client_id);
    f_add(f, "resource", resource);
}

static int exchange(flow *fl, tc_response *r) {
    form f;
    token_form(fl, VERIFIER, &f);
    int st = rq("POST", "/token", FORM, f_str(&f), r);
    f_free(&f);
    if (st == 200) {
        jstr(r, "access_token", fl->access, sizeof fl->access);
        jstr(r, "refresh_token", fl->refresh, sizeof fl->refresh);
    }
    return st;
}

static int refresh(flow *fl, const char *token, tc_response *r) {
    form f;
    f_init(&f);
    f_add(&f, "grant_type", "refresh_token");
    f_add(&f, "refresh_token", token);
    f_add(&f, "client_id", fl->client_id);
    int st = rq("POST", "/token", FORM, f_str(&f), r);
    f_free(&f);
    return st;
}

static int revoke_token(flow *fl, const char *token, tc_response *r) {
    form f;
    f_init(&f);
    f_add(&f, "token", token);
    f_add(&f, "client_id", fl->client_id);
    int st = rq("POST", "/revoke", FORM, f_str(&f), r);
    f_free(&f);
    return st;
}

// ---- /mcp ------------------------------------------------------------------------------------------------------

static int mcp(const char *access, const char *extra_headers, const char *body, tc_response *r) {
    char hdr[2600];
    snprintf(hdr, sizeof hdr, JSONCT "Accept: application/json, text/event-stream\r\n%s%s%s", access ? "Authorization: Bearer " : "",
             access ? access : "", access ? "\r\n" : "");
    if (extra_headers) {
        size_t n = strlen(hdr);
        snprintf(hdr + n, sizeof hdr - n, "%s", extra_headers);
    }
    return rq("POST", "/mcp", hdr, body, r);
}

// A tools/call, the text of its first content block into out.
static int call_tool(const char *access, const char *name, const char *args, char *out, size_t cap) {
    char body[900];
    snprintf(body, sizeof body, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"%s\",\"arguments\":%s}}", name, args);
    tc_response r;
    int st = mcp(access, NULL, body, &r);
    jstr(&r, "result.content.0.text", out, cap);
    if (st != 200) dump("tools/call", &r);
    tc_response_free(&r);
    return st;
}

// ---- concurrency (13) ----------------------------------------------------------------------------------------

typedef struct {
    atomic_int *go;
    char        body[1500];
    int         status;
} racer;

static void *racer_run(void *arg) {
    racer *x = arg;
    while (!atomic_load(x->go)) sched_yield();
    tc_response r;
    memset(&r, 0, sizeof r);
    x->status = tc_http(g_port, "POST", "/token", FORM, x->body, strlen(x->body), &r) == 0 ? r.status : -1;
    tc_response_free(&r);
    return NULL;
}

// Both of two requests with one code at once: how many were answered 200.
static int race_for_code(flow *fl) {
    form f;
    token_form(fl, VERIFIER, &f);
    atomic_int go = 0;
    racer a = { .go = &go }, b = { .go = &go };
    snprintf(a.body, sizeof a.body, "%s", f_str(&f));
    snprintf(b.body, sizeof b.body, "%s", f_str(&f));
    f_free(&f);
    pthread_t ta, tb;
    pthread_create(&ta, NULL, racer_run, &a);
    pthread_create(&tb, NULL, racer_run, &b);
    usleep(20000);
    atomic_store(&go, 1);
    pthread_join(ta, NULL);
    pthread_join(tb, NULL);
    return (a.status == 200) + (b.status == 200);
}

// ---- the trusted proxy rounds (15) ---------------------------------------------------------------------------

// One login post from `viewer` (an X-Forwarded-For value, or NULL for none), as the login page's form carries it.
static int login_from(flow *fl, const char *viewer, const char *user, const char *password) {
    char hdr[160] = "";
    if (viewer) snprintf(hdr, sizeof hdr, "X-Forwarded-For: %s\r\n", viewer);
    tc_response r;
    int st = post_step(fl, "login", user, password, NULL, hdr, &r);
    tc_response_free(&r);
    return st;
}

// Posts logins, each by a name of its own (so the per-account bucket, which is every address's, is not what runs out) and
// each from viewer(i), until a 429, at most `max`. Returns the number answered before the first 429 (max when none).
static int until_limited(flow *fl, int max, const char *(*viewer)(int i, char *buf, size_t cap)) {
    char buf[64], name[32];
    for (int i = 0; i < max; i++) {
        snprintf(name, sizeof name, "nobody-%d", i);
        if (login_from(fl, viewer(i, buf, sizeof buf), name, "wrong-wrong-wrong") == 429) return i;
    }
    return max;
}
static const char *same_viewer(int i, char *buf, size_t cap) { (void)i; snprintf(buf, cap, "198.51.100.1"); return buf; }
static const char *every_viewer(int i, char *buf, size_t cap) { snprintf(buf, cap, "198.51.100.%d", 10 + i); return buf; }

// ---- the test ---------------------------------------------------------------------------------------------------

static void the_whole_trip(void) {
    tc_response r;
    char v[2300], v2[2300];
    flow fl;
    memset(&fl, 0, sizeof fl);

    A(0, tp_tempdir(g_dbdir, sizeof g_dbdir) == 0);
    g_port = free_port();
    A(0, g_port > 0);
    g_srv_port = g_port;
    snprintf(g_pub, sizeof g_pub, "http://127.0.0.1:%d", g_port);
    server_start(NULL);

    // The accounts, made ahead of time as an operator does (the platform's sign-up route).
    first_party owner, guest;
    memset(&owner, 0, sizeof owner);
    memset(&guest, 0, sizeof guest);
    A(0, wire_session("signup", 1, OWNER, PASSWORD, &owner) == 200);
    A(0, wire_session("signup", 1, GUEST, PASSWORD, &guest) == 200);

    // (1) no token: 401 with the pointer to the metadata, and no error attribute (RFC 6750 3.1: none was presented).
    const char *INIT =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\","
        "\"capabilities\":{},\"clientInfo\":{\"name\":\"smoke\",\"version\":\"1\"}}}";
    int st = mcp(NULL, NULL, INIT, &r);
    A(1, st == 401);
    if (st != 401) dump("(1)", &r);
    char meta[256];
    snprintf(v, sizeof v, "resource_metadata=\"%s/.well-known/oauth-protected-resource/mcp\"", g_pub);
    A(1, header_has(&r, "WWW-Authenticate", "Bearer "));
    A(1, header_has(&r, "WWW-Authenticate", v));
    A(1, !header_has(&r, "WWW-Authenticate", "error="));
    tc_header(&r, "WWW-Authenticate", v2, sizeof v2);
    {   // the URL the challenge names, reduced to its path
        const char *a = strstr(v2, "resource_metadata=\"");
        meta[0] = 0;
        if (a) {
            a += strlen("resource_metadata=\"");
            size_t n = strcspn(a, "\"");
            size_t pl = strlen(g_pub);
            if (n > pl && n - pl < sizeof meta && strncmp(a, g_pub, pl) == 0) {
                memcpy(meta, a + pl, n - pl);
                meta[n - pl] = 0;
            }
        }
    }
    tc_response_free(&r);

    // (2) the metadata: the URL the challenge names, the root form, and the authorization server's document.
    A(2, meta[0] != 0);
    st = rq("GET", meta, NULL, NULL, &r);
    A_STATUS(2, r, 200);
    snprintf(v, sizeof v, "%s/mcp", g_pub);
    A(2, jis(&r, "resource", v));
    A(2, jis(&r, "authorization_servers.0", g_pub));
    A(2, jis(&r, "scopes_supported.0", "mcp"));
    A(2, jis(&r, "bearer_methods_supported.0", "header"));
    A(2, header_is(&r, "Access-Control-Allow-Origin", "*"));
    tc_response_free(&r);
    rq("GET", "/.well-known/oauth-protected-resource", NULL, NULL, &r);
    A_STATUS(2, r, 200);
    A(2, jis(&r, "resource", v));
    tc_response_free(&r);
    rq("GET", "/.well-known/oauth-authorization-server", NULL, NULL, &r);
    A_STATUS(2, r, 200);
    A(2, jis(&r, "issuer", g_pub));
    const struct { const char *key, *path; } EP[] = { { "authorization_endpoint", "/authorize" }, { "token_endpoint", "/token" },
                                                     { "registration_endpoint", "/register" }, { "revocation_endpoint", "/revoke" } };
    for (size_t i = 0; i < sizeof EP / sizeof EP[0]; i++) {
        snprintf(v, sizeof v, "%s%s", g_pub, EP[i].path);
        A(2, jis(&r, EP[i].key, v));
    }
    A(2, jis(&r, "code_challenge_methods_supported.0", "S256"));
    A(2, cb_json_array_len(body_of(&r), r.body.len, "code_challenge_methods_supported") == 1);
    A(2, strstr(body_of(&r), "\"authorization_response_iss_parameter_supported\":true") != NULL);
    A(2, jis(&r, "grant_types_supported.0", "authorization_code") && jis(&r, "grant_types_supported.1", "refresh_token"));
    tc_response_free(&r);

    // (3) registration: a loopback redirect, and an evil one.
    register_client(&fl, REDIRECT, 201);
    A(3, strlen(fl.client_id) == 24 && fl.client_id[0] == 'c');
    flow evil;
    memset(&evil, 0, sizeof evil);
    rq("POST", "/register", JSONCT, "{\"redirect_uris\":[\"https://evil.example/cb\"],\"client_name\":\"Evil\"}", &r);
    A_STATUS(3, r, 400);
    A(3, jis(&r, "error", "invalid_redirect_uri"));
    tc_response_free(&r);
    rq("POST", "/register", JSONCT, "{\"redirect_uris\":[\"http://127.0.0.1.evil.example/cb\"]}", &r);
    A_STATUS(3, r, 400);
    A(3, jis(&r, "error", "invalid_redirect_uri"));
    tc_response_free(&r);

    // (4) the authorization request: the login page, as a browser gets it.
    st = authorize_get(&fl, "state-1 &x", &r);
    A_STATUS(4, r, 200);
    A(4, header_has(&r, "Content-Type", "text/html"));
    A(4, header_is(&r, "Cache-Control", "no-store"));
    A(4, header_is(&r, "X-Frame-Options", "DENY"));
    A(4, header_is(&r, "Referrer-Policy", "no-referrer"));
    A(4, header_is(&r, "X-Content-Type-Options", "nosniff"));
    A(4, header_has(&r, "Content-Security-Policy", "default-src 'none'"));
    A(4, header_has(&r, "Content-Security-Policy", "frame-ancestors 'none'"));
    A(4, header_has(&r, "Content-Security-Policy", "form-action 'self'"));
    A(4, !body_has(&r, "<script"));
    A(4, body_has(&r, "Test MCP Client"));
    A(4, body_has(&r, "name=\"password\""));
    take_page(&fl, &r);
    A(4, fl.csrf[0] != 0);
    tc_response_free(&r);

    // (5) a wrong password: the page again with its error; the right one: the consent page.
    st = post_step(&fl, "login", OWNER, "wrong-wrong-wrong", NULL, NULL, &r);
    A(5, st == 401);   // the refusal is a page, whose status says the credentials failed (unit_oauth_flow.c holds it)
    A(5, body_has(&r, "Wrong username or password"));
    A(5, !body_has(&r, "Allow access?"));
    tc_response_free(&r);
    st = post_step(&fl, "login", OWNER, PASSWORD, NULL, NULL, &r);
    A(5, st == 200);
    A(5, body_has(&r, "Allow access?"));
    A(5, body_has(&r, "Test MCP Client"));
    A(5, body_has(&r, "127.0.0.1"));
    A(5, header_is(&r, "Cache-Control", "no-store"));
    take_page(&fl, &r);
    A(5, fl.user[0] != 0);
    tc_response_free(&r);

    // (6) consent: the redirect to the registered URI with the code, the state and the issuer.
    st = post_step(&fl, "consent", NULL, NULL, "allow", NULL, &r);
    A_STATUS(6, r, 302);
    tc_header(&r, "Location", v, sizeof v);
    A(6, strncmp(v, REDIRECT "?", sizeof REDIRECT) == 0);
    loc_param(&r, "code", fl.code, sizeof fl.code);
    A(6, strlen(fl.code) == 43);
    loc_param(&r, "state", v2, sizeof v2);
    A(6, strcmp(v2, "state-1 &x") == 0);
    loc_param(&r, "iss", v2, sizeof v2);
    A(6, strcmp(v2, g_pub) == 0);
    tc_response_free(&r);

    // (7) the code for tokens; the same code again; the first session gone; a fresh code.
    st = exchange(&fl, &r);
    A_STATUS(7, r, 200);
    A(7, jis(&r, "token_type", "Bearer") || jis(&r, "token_type", "bearer"));
    A(7, jis(&r, "scope", "mcp"));
    A(7, fl.access[0] && fl.refresh[0] == 'o' && fl.refresh[1] == '1');
    A(7, header_is(&r, "Cache-Control", "no-store"));
    tc_response_free(&r);
    char first_access[2200];
    snprintf(first_access, sizeof first_access, "%s", fl.access);
    flow replay = fl;
    A(7, mcp(first_access, NULL, INIT, &r) == 200);   // it works until the code is replayed
    tc_response_free(&r);
    st = exchange(&replay, &r);
    A_STATUS(7, r, 400);
    A(7, jis(&r, "error", "invalid_grant"));
    tc_response_free(&r);
    st = mcp(first_access, NULL, INIT, &r);
    A_STATUS(7, r, 401);
    A(7, header_has(&r, "WWW-Authenticate", "error=\"invalid_token\""));
    tc_response_free(&r);
    A(7, refresh(&fl, fl.refresh, &r) == 400);   // its refresh token is gone with the session
    tc_response_free(&r);

    // A code is for its verifier and its redirect URI alone (each of these spends its code).
    for (int wrong = 0; wrong < 2; wrong++) {
        flow pk;
        memset(&pk, 0, sizeof pk);
        snprintf(pk.client_id, sizeof pk.client_id, "%s", fl.client_id);
        A(7, get_code(&pk, OWNER, "pkce"));
        form f;
        token_form_to(&pk, wrong ? VERIFIER : "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", wrong ? "http://127.0.0.1:1/other" : REDIRECT, &f);
        st = rq("POST", "/token", FORM, f_str(&f), &r);
        f_free(&f);
        A_STATUS(7, r, 400);
        A(7, jis(&r, "error", "invalid_grant"));
        tc_response_free(&r);
    }

    A(7, get_code(&fl, OWNER, "state-2"));
    A(7, exchange(&fl, &r) == 200);
    tc_response_free(&r);
    char access2[2200], refresh2[80];
    snprintf(access2, sizeof access2, "%s", fl.access);
    snprintf(refresh2, sizeof refresh2, "%s", fl.refresh);

    // (8) the tools, as the owner.
    st = mcp(access2, NULL, INIT, &r);
    A_STATUS(8, r, 200);
    A(8, jis(&r, "jsonrpc", "2.0"));
    A(8, strstr(body_of(&r), "\"id\":1") != NULL);
    A(8, jis(&r, "result.protocolVersion", "2025-06-18"));
    A(8, jis(&r, "result.serverInfo.name", "mcp-todo"));
    A(8, cb_json_find(body_of(&r), r.body.len, "result.capabilities.tools", NULL) == CB_JSON_OBJ);
    A(8, header_has(&r, "Content-Type", "application/json"));
    tc_response_free(&r);
    mcp(access2, NULL, "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"1999-01-01\"}}", &r);
    A(8, jis(&r, "result.protocolVersion", "2025-11-25") && strstr(body_of(&r), "\"id\":\"x\"") != NULL);
    tc_response_free(&r);
    st = mcp(access2, "MCP-Protocol-Version: 2025-06-18\r\n", "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}", &r);
    A_STATUS(8, r, 202);
    A(8, r.body.len == 0);
    tc_response_free(&r);
    mcp(access2, NULL, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}", &r);
    A(8, strstr(body_of(&r), "\"result\":{}") != NULL);
    tc_response_free(&r);
    mcp(access2, NULL, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}", &r);
    A(8, jis(&r, "result.tools.0.name", "add_todo") && jis(&r, "result.tools.1.name", "list_todos"));
    A(8, jis(&r, "result.tools.0.inputSchema.required.0", "text"));
    tc_response_free(&r);
    mcp(access2, NULL, "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"resources/list\"}", &r);
    A(8, strstr(body_of(&r), "\"code\":-32601") != NULL);
    tc_response_free(&r);
    mcp(access2, NULL, "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"nope\"}}", &r);
    A(8, strstr(body_of(&r), "\"code\":-32602") != NULL);
    tc_response_free(&r);
    mcp(access2, NULL, "{not json", &r);
    A(8, r.status == 400 && strstr(body_of(&r), "\"code\":-32700") != NULL);
    tc_response_free(&r);
    mcp(access2, NULL, "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}]", &r);
    A(8, r.status == 400 && strstr(body_of(&r), "\"code\":-32600") != NULL);
    tc_response_free(&r);
    mcp(access2, "MCP-Protocol-Version: 1999-01-01\r\n", "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"ping\"}", &r);
    A(8, r.status == 400);
    tc_response_free(&r);

    char out[600];
    A(8, call_tool(access2, "list_todos", "{}", out, sizeof out) == 200 && strcmp(out, "no items") == 0);
    A(8, call_tool(access2, "add_todo", "{\"text\":\"buy milk\"}", out, sizeof out) == 200 && strcmp(out, "added") == 0);
    A(8, call_tool(access2, "add_todo", "{\"text\":\"write \\\"tests\\\"\"}", out, sizeof out) == 200 && strcmp(out, "added") == 0);
    A(8, call_tool(access2, "list_todos", "{}", out, sizeof out) == 200);
    A(8, strstr(out, "buy milk") != NULL && strstr(out, "write \"tests\"") != NULL);
    A(8, call_tool(access2, "add_todo", "{}", out, sizeof out) == 200);   // -32602, no text
    // One person's list is not another's: the guest signs in through the same trip.
    flow gf;
    memset(&gf, 0, sizeof gf);
    register_client(&gf, REDIRECT, 201);
    A(8, get_code(&gf, GUEST, "guest-state") && exchange(&gf, &r) == 200);
    tc_response_free(&r);
    A(8, call_tool(gf.access, "list_todos", "{}", out, sizeof out) == 200 && strcmp(out, "no items") == 0);
    A(8, call_tool(gf.access, "add_todo", "{\"text\":\"guest item\"}", out, sizeof out) == 200);
    A(8, call_tool(access2, "list_todos", "{}", out, sizeof out) == 200 && strstr(out, "guest item") == NULL);

    // (16) the Origin rule, before the token check; GET is 405.
    st = mcp(NULL, "Origin: http://evil.example\r\n", INIT, &r);
    A_STATUS(16, r, 403);
    tc_response_free(&r);
    st = mcp(access2, "Origin: http://evil.example\r\n", INIT, &r);
    A_STATUS(16, r, 403);
    tc_response_free(&r);
    st = mcp(access2, "Origin: " ORIGIN_OK "\r\n", INIT, &r);
    A_STATUS(16, r, 200);
    tc_response_free(&r);
    st = rq("GET", "/mcp", "Accept: text/event-stream\r\n", NULL, &r);
    A_STATUS(16, r, 405);
    A(16, header_is(&r, "Allow", "POST"));
    tc_response_free(&r);
    st = rq("GET", "/mcp", "Origin: http://evil.example\r\n", NULL, &r);
    A_STATUS(16, r, 403);
    tc_response_free(&r);

    // (9) refresh: a new pair. The spent token again, within the grace, is a retry and gets a pair too.
    int64_t spent_at = cb_mono_ms();
    st = refresh(&fl, refresh2, &r);
    A_STATUS(9, r, 200);
    char access3[2200], refresh3[80];
    jstr(&r, "access_token", access3, sizeof access3);
    jstr(&r, "refresh_token", refresh3, sizeof refresh3);
    A(9, refresh3[0] == 'o' && strcmp(refresh3, refresh2) != 0 && access3[0] != 0);
    tc_response_free(&r);
    A(9, mcp(access3, NULL, INIT, &r) == 200);
    tc_response_free(&r);
    st = refresh(&fl, refresh2, &r);
    A_STATUS(9, r, 200);   // within the 10 s grace: a retry of the refresh that was lost, not reuse
    char refresh4[80];
    jstr(&r, "refresh_token", refresh4, sizeof refresh4);
    tc_response_free(&r);
    A(9, refresh4[0] == 'o');

    // (11) first-party and OAuth tokens are not each other's.
    st = mcp(owner.access, NULL, INIT, &r);
    A_STATUS(11, r, 401);
    A(11, header_has(&r, "WWW-Authenticate", "error=\"invalid_token\""));
    tc_response_free(&r);
    {
        const uint8_t pw[] = { 1, 5, 4, 'a', 'b', 'c', 'd', 4, 'e', 'f', 'g', 'h' };
        char hdr[2600];
        snprintf(hdr, sizeof hdr, "Content-Type: application/octet-stream\r\nAuthorization: Bearer %s\r\n", access3);
        memset(&r, 0, sizeof r);
        st = tc_http(g_port, "POST", "/v1/auth/password", hdr, pw, sizeof pw, &r) == 0 ? r.status : -1;
        A_STATUS(11, r, 401);
        tc_response_free(&r);
        // the first-party token does reach it (the route answers its own refusal for the wrong current password, not 401)
        snprintf(hdr, sizeof hdr, "Content-Type: application/octet-stream\r\nAuthorization: Bearer %s\r\n", owner.access);
        memset(&r, 0, sizeof r);
        st = tc_http(g_port, "POST", "/v1/auth/password", hdr, pw, sizeof pw, &r) == 0 ? r.status : -1;
        A(11, st != 401 && st != -1);
        tc_response_free(&r);
    }
    // a first-party refresh token at /token, and an OAuth one at /v1/auth/refresh, are no tokens there
    A(11, refresh(&fl, owner.refresh, &r) == 400 && jis(&r, "error", "invalid_grant"));
    tc_response_free(&r);
    {
        uint8_t b[128];
        size_t n = 0;
        b[n++] = 1;
        b[n++] = 3;
        b[n++] = (uint8_t)strlen(refresh4);
        memcpy(b + n, refresh4, strlen(refresh4));
        n += strlen(refresh4);
        memset(&r, 0, sizeof r);
        st = tc_http(g_port, "POST", "/v1/auth/refresh", "Content-Type: application/octet-stream\r\n", b, n, &r) == 0 ? r.status : -1;
        A(11, st >= 400 && st < 500);
        if (!(st >= 400 && st < 500)) dump("(11) /v1/auth/refresh", &r);
        tc_response_free(&r);
    }
    // an OAuth token's refresh still works after those refusals (the refusal did not burn it)
    st = refresh(&fl, refresh4, &r);
    A_STATUS(11, r, 200);
    char refresh5[80], access5[2200];
    jstr(&r, "refresh_token", refresh5, sizeof refresh5);
    jstr(&r, "access_token", access5, sizeof access5);
    tc_response_free(&r);

    // (12) restart on the same database: the refresh token and the todos survive.
    server_stop();
    server_start(NULL);
    st = refresh(&fl, refresh5, &r);
    A_STATUS(12, r, 200);
    char refresh6[80], access6[2200];
    jstr(&r, "refresh_token", refresh6, sizeof refresh6);
    jstr(&r, "access_token", access6, sizeof access6);
    tc_response_free(&r);
    A(12, call_tool(access6, "list_todos", "{}", out, sizeof out) == 200 && strstr(out, "buy milk") != NULL);
    A(12, mcp(access5, NULL, INIT, &r) == 200);   // the access token made before the restart is still good (same secret)
    tc_response_free(&r);

    // (13) two token requests for one code at once: exactly one wins. Twice.
    for (int round = 0; round < 2; round++) {
        flow rf;
        memset(&rf, 0, sizeof rf);
        snprintf(rf.client_id, sizeof rf.client_id, "%s", fl.client_id);
        A(13, get_code(&rf, OWNER, "race"));
        A(13, race_for_code(&rf) == 1);
    }

    // (10) revoke: a session of its own.
    flow rv;
    memset(&rv, 0, sizeof rv);
    snprintf(rv.client_id, sizeof rv.client_id, "%s", fl.client_id);
    A(10, get_code(&rv, OWNER, "revoke-state") && exchange(&rv, &r) == 200);
    tc_response_free(&r);
    A(10, mcp(rv.access, NULL, INIT, &r) == 200);
    tc_response_free(&r);
    st = revoke_token(&rv, rv.refresh, &r);
    A_STATUS(10, r, 200);
    tc_response_free(&r);
    st = revoke_token(&rv, rv.refresh, &r);   // again: RFC 7009, still 200
    A_STATUS(10, r, 200);
    tc_response_free(&r);
    st = mcp(rv.access, NULL, INIT, &r);
    A_STATUS(10, r, 401);
    tc_response_free(&r);
    st = refresh(&rv, rv.refresh, &r);
    A_STATUS(10, r, 400);
    A(10, jis(&r, "error", "invalid_grant"));
    tc_response_free(&r);

    server_stop();

    // (15) without CBASE_TRUSTED_PROXIES a forwarded header changes nothing: every request is from the peer, so the
    // address's login bucket (20 an 5 minutes) runs out at the same count whatever the header says.
    server_start(NULL);
    {
        flow pf;
        memset(&pf, 0, sizeof pf);
        snprintf(pf.client_id, sizeof pf.client_id, "%s", fl.client_id);
        A(15, authorize_get(&pf, "xff", &r) == 200);
        take_page(&pf, &r);
        tc_response_free(&r);
        int n = until_limited(&pf, 30, every_viewer);   // a different forwarded client each time
        A(15, n >= 20 && n <= 21);
        if (!(n >= 20 && n <= 21)) fprintf(stderr, "(15) untrusted: limited after %d\n", n);
    }
    server_stop();

    // (15) with it, the limits follow the forwarded client.
    server_start("CBASE_TRUSTED_PROXIES=127.0.0.1");
    {
        flow pf;
        memset(&pf, 0, sizeof pf);
        snprintf(pf.client_id, sizeof pf.client_id, "%s", fl.client_id);
        A(15, authorize_get(&pf, "proxy", &r) == 200);
        take_page(&pf, &r);
        tc_response_free(&r);
        int n = until_limited(&pf, 30, same_viewer);    // client A alone
        A(15, n >= 20 && n <= 21);
        if (!(n >= 20 && n <= 21)) fprintf(stderr, "(15) trusted, one client: limited after %d\n", n);
        A(15, login_from(&pf, "198.51.100.1", "nobody-a", "wrong-wrong-wrong") == 429);              // A is still limited
        A(15, login_from(&pf, "198.51.100.2", "nobody-b", "wrong-wrong-wrong") == 401);              // B is not
        A(15, login_from(&pf, "203.0.113.9, 198.51.100.2", "nobody-c", "wrong-wrong-wrong") == 401); // the right-most entry that is no proxy: B
        A(15, login_from(&pf, NULL, "nobody-d", "wrong-wrong-wrong") == 401);                         // the peer (127.0.0.1) itself is not A either
        // The per-account bucket (10 an 5 minutes) is every address's: the 11th attempt at one name is 429 from a new address.
        char other[32];
        for (int i = 0; i < 10; i++) {
            snprintf(other, sizeof other, "198.51.100.%d", 100 + i);
            A(15, login_from(&pf, other, "nobody-same", "wrong-wrong-wrong") == 401);
        }
        A(15, login_from(&pf, "198.51.100.200", "nobody-same", "wrong-wrong-wrong") == 429);
        // The lockout is the account's: six wrong passwords from C, and the right one from D is refused too.
        for (int i = 0; i < 6; i++) login_from(&pf, "198.51.100.3", OWNER, "wrong-wrong-wrong");
        A(15, login_from(&pf, "198.51.100.4", OWNER, PASSWORD) == 429);
    }

    // (9, continued) past the grace the spent token is reuse: the session ends, the newest tokens with it.
    server_stop();
    server_start(NULL);   // a fresh process: no limit of the last round remains
    {
        int64_t wait = spent_at + GRACE_MS + 600 - cb_mono_ms();
        if (wait > 0) usleep((useconds_t)wait * 1000);
    }
    st = refresh(&fl, refresh2, &r);
    A_STATUS(9, r, 400);
    A(9, jis(&r, "error", "invalid_grant"));
    tc_response_free(&r);
    st = refresh(&fl, refresh6, &r);   // the newest refresh token of that session
    A_STATUS(9, r, 400);
    tc_response_free(&r);
    st = mcp(access6, NULL, INIT, &r);
    A_STATUS(9, r, 401);
    tc_response_free(&r);

    // (14) every OAuth answer was no-store.
    int bad = 0;
    for (int i = 0; i < g_ncap; i++) {
        const char *h = g_cap[i].head;
        const char *p = strcasestr(h, "Cache-Control: no-store");
        if (!p) {
            bad++;
            fprintf(stderr, "(14) no Cache-Control: no-store on %s\n%s\n", g_cap[i].path, h);
        }
    }
    A(14, bad == 0);
    A(14, g_ncap >= 40);   // a check that saw nothing proves nothing

    server_stop();
    char p[300];
    snprintf(p, sizeof p, "%s/todo.sqlite", g_dbdir);
    unlink(p);
    snprintf(p, sizeof p, "%s/todo.sqlite-wal", g_dbdir);
    unlink(p);
    snprintf(p, sizeof p, "%s/todo.sqlite-shm", g_dbdir);
    unlink(p);
    rmdir(g_dbdir);
}

// ---- the prefix-stripping proxy of (17) -----------------------------------------------------------------------
//
// What a Caddy `handle_path /openloops/*` in front of the app does, and nothing more: a path under PREFIX goes to the
// server with the prefix removed; the two well-known paths RFC 9728 and RFC 8414 insert the prefix into go unchanged;
// every other path is answered 404 here (so a URL of the flow that leaves the prefix fails the test). It sets
// X-Forwarded-For, as the server's CBASE_TRUSTED_PROXIES expects. One request per connection, one at a time.

#define PREFIX "/openloops"
#define WK_PRM "/.well-known/oauth-protected-resource" PREFIX "/"
#define WK_AS  "/.well-known/oauth-authorization-server" PREFIX

static struct {
    int         lfd;
    atomic_int  stop;
    pthread_t   th;
    atomic_int  stripped, unchanged, refused;
    char        refused_path[4][112];   // the method (15), a blank, 80 bytes of the target
} g_px;

// Reads one HTTP message (head and its Content-Length body) from fd into `in`.
static bool px_read(int fd, cb_buf *in, size_t *head_len, size_t *body_len) {
    for (;;) {
        char *he = strstr((char *)cb_buf_cstr(in), "\r\n\r\n");
        if (he) {
            *head_len = (size_t)(he - (char *)in->p) + 4;
            char *cl = strcasestr((char *)in->p, "\r\ncontent-length:");
            size_t want = 0;
            if (cl && cl < he) want = (size_t)strtoul(cl + strlen("\r\ncontent-length:"), NULL, 10);
            *body_len = want;
            if (in->len >= *head_len + want) return true;
        }
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, 10000) <= 0) return false;
        if (!cb_buf_reserve(in, 8192)) return false;
        ssize_t n = recv(fd, in->p + in->len, in->cap - in->len - 1, 0);
        if (n <= 0) return false;
        in->len += (size_t)n;
        in->p[in->len] = 0;
    }
}

static void px_send_all(int fd, const void *p, size_t n) {
    const char *b = p;
    while (n) {
        ssize_t w = send(fd, b, n, 0);
        if (w <= 0) return;
        b += w;
        n -= (size_t)w;
    }
}

// Where the proxy sends a client's target: the path and query for the server, or NULL for a 404 here.
static const char *px_route(const char *target, char *up, size_t cap) {
    const char *q = strchr(target, '?');
    size_t pl = q ? (size_t)(q - target) : strlen(target);
    size_t plen = strlen(PREFIX);
    if (pl >= plen && strncmp(target, PREFIX, plen) == 0 && (pl == plen || target[plen] == '/')) {
        if (pl == plen) snprintf(up, cap, "/%s", q ? q : "");
        else snprintf(up, cap, "%s", target + plen);
        atomic_fetch_add(&g_px.stripped, 1);
        return up;
    }
    if ((pl > strlen(WK_PRM) && strncmp(target, WK_PRM, strlen(WK_PRM)) == 0) ||
        (pl == strlen(WK_AS) && strncmp(target, WK_AS, pl) == 0)) {
        atomic_fetch_add(&g_px.unchanged, 1);
        return target;
    }
    return NULL;
}

static void px_serve(int cfd) {
    cb_buf in;
    cb_buf_init(&in);
    size_t head_len = 0, body_len = 0;
    char method[16], target[2048], up[2100];
    if (px_read(cfd, &in, &head_len, &body_len) && sscanf((char *)in.p, "%15s %2047s", method, target) == 2) {
        const char *fwd = px_route(target, up, sizeof up);
        if (!fwd) {
            int k = atomic_fetch_add(&g_px.refused, 1);
            if (k < 4) snprintf(g_px.refused_path[k], sizeof g_px.refused_path[0], "%s %.80s", method, target);
            static const char NF[] = "HTTP/1.1 404 Not Found\r\nContent-Length: 10\r\nConnection: close\r\n\r\nnot found\n";
            px_send_all(cfd, NF, sizeof NF - 1);
        } else {
            // The request with the new target, and Connection and X-Forwarded-For replaced.
            cb_buf out;
            cb_buf_init(&out);
            cb_buf_printf(&out, "%s %s HTTP/1.1\r\n", method, fwd);
            const char *line = strstr((char *)in.p, "\r\n") + 2;
            const char *end = (char *)in.p + head_len - 2;
            while (line < end) {
                const char *e = strstr(line, "\r\n");
                size_t n = (size_t)(e - line) + 2;
                if (strncasecmp(line, "x-forwarded-for:", 16) != 0 && strncasecmp(line, "connection:", 11) != 0)
                    cb_buf_append(&out, line, n);
                line += n;
            }
            cb_buf_puts(&out, "X-Forwarded-For: 198.51.100.77\r\nConnection: close\r\n\r\n");
            cb_buf_append(&out, in.p + head_len, body_len);
            int ufd = tc_connect(g_srv_port);
            if (ufd >= 0) {
                px_send_all(ufd, out.p, out.len);
                cb_buf rs;
                cb_buf_init(&rs);
                size_t rh = 0, rb = 0;
                if (px_read(ufd, &rs, &rh, &rb)) px_send_all(cfd, rs.p, rh + rb);
                cb_buf_free(&rs);
                close(ufd);
            }
            cb_buf_free(&out);
        }
    }
    cb_buf_free(&in);
    close(cfd);
}

static void *px_run(void *arg) {
    (void)arg;
    while (!atomic_load(&g_px.stop)) {
        struct pollfd p = { g_px.lfd, POLLIN, 0 };
        if (poll(&p, 1, 100) <= 0) continue;
        int cfd = accept(g_px.lfd, NULL, NULL);
        if (cfd >= 0) px_serve(cfd);
    }
    return NULL;
}

static bool px_start(int port) {
    memset(&g_px, 0, sizeof g_px);
    g_px.lfd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(g_px.lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (g_px.lfd < 0 || bind(g_px.lfd, (struct sockaddr *)&a, sizeof a) != 0 || listen(g_px.lfd, 16) != 0) return false;
    return pthread_create(&g_px.th, NULL, px_run, NULL) == 0;
}

static void px_stop(void) {
    atomic_store(&g_px.stop, 1);
    pthread_join(g_px.th, NULL);
    close(g_px.lfd);
}

// ---- (17) the trip behind a path prefix -----------------------------------------------------------------------

static char g_origin[64];   // http://127.0.0.1:<proxy port>: what the client's URLs begin with

// One request to an absolute URL the server advertised: it must be on the public origin, and goes to the proxy as its path.
static int rqu(const char *method, const char *url, const char *headers, const char *body, tc_response *r) {
    size_t ol = strlen(g_origin);
    if (strncmp(url, g_origin, ol) != 0 || (url[ol] != '/' && url[ol] != 0)) {
        fprintf(stderr, "(17) a URL off the public origin: \"%s\"\n", url);
        memset(r, 0, sizeof *r);
        return -1;
    }
    return rq(method, url[ol] ? url + ol : "/", headers, body, r);
}

// The action of the page's form, unescaped, or "".
static void form_action(const tc_response *r, char *out, size_t cap) {
    static const char KEY[] = "<form method=\"post\" action=\"";
    out[0] = 0;
    const char *p = strstr(body_of(r), KEY);
    if (!p) return;
    p += sizeof KEY - 1;
    char raw[700];
    size_t n = strcspn(p, "\"");
    if (n >= sizeof raw) return;
    memcpy(raw, p, n);
    raw[n] = 0;
    unescape(raw, out, cap);
}

// The resource_metadata URL of a WWW-Authenticate header, or "".
static void challenge_metadata(const tc_response *r, char *out, size_t cap) {
    char h[1500];
    out[0] = 0;
    if (!tc_header(r, "WWW-Authenticate", h, sizeof h)) return;
    const char *a = strstr(h, "resource_metadata=\"");
    if (!a) return;
    a += strlen("resource_metadata=\"");
    size_t n = strcspn(a, "\"");
    if (n < cap) {
        memcpy(out, a, n);
        out[n] = 0;
    }
}

static void the_trip_behind_a_prefix(void) {
    tc_response r;
    char v[2300], url[700];
    A(0, tp_tempdir(g_dbdir, sizeof g_dbdir) == 0);
    g_srv_port = free_port();
    g_port = free_port();
    A(0, g_srv_port > 0 && g_port > 0 && g_srv_port != g_port);
    snprintf(g_origin, sizeof g_origin, "http://127.0.0.1:%d", g_port);
    const int pn = snprintf(g_pub, sizeof g_pub, "%s" PREFIX, g_origin);
    A(0, pn > 0 && (size_t)pn < sizeof g_pub);
    A(0, px_start(g_port));
    server_start("CBASE_TRUSTED_PROXIES=127.0.0.1");

    first_party owner;
    memset(&owner, 0, sizeof owner);
    A(0, wire_session("signup", 1, OWNER, PASSWORD, &owner) == 200);

    // The proxy is strict: a root path outside the prefix never reaches the server.
    A(17, rq("GET", "/authorize", NULL, NULL, &r) == 404);
    tc_response_free(&r);
    A(17, rq("GET", "/.well-known/oauth-authorization-server", NULL, NULL, &r) == 404);
    tc_response_free(&r);
    A(17, atomic_load(&g_px.refused) == 2);
    atomic_store(&g_px.refused, 0);

    // The 401: its resource_metadata is RFC 9728 section 3.1's, the well-known segment inserted after the host.
    const char *INIT =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\","
        "\"capabilities\":{},\"clientInfo\":{\"name\":\"smoke\",\"version\":\"1\"}}}";
    snprintf(url, sizeof url, "%s/mcp", g_pub);
    A(17, rqu("POST", url, JSONCT "Accept: application/json, text/event-stream\r\n", INIT, &r) == 401);
    char prm_url[700];
    challenge_metadata(&r, prm_url, sizeof prm_url);
    snprintf(v, sizeof v, "%s/.well-known/oauth-protected-resource" PREFIX "/mcp", g_origin);
    A(17, strcmp(prm_url, v) == 0);
    if (strcmp(prm_url, v) != 0) dump("(17) 401", &r);
    tc_response_free(&r);

    // The protected resource document, from the URL the challenge named.
    A(17, rqu("GET", prm_url, NULL, NULL, &r) == 200);
    char resource[700], issuer[700];
    jstr(&r, "resource", resource, sizeof resource);
    jstr(&r, "authorization_servers.0", issuer, sizeof issuer);
    snprintf(v, sizeof v, "%s/mcp", g_pub);
    A(17, strcmp(resource, v) == 0);
    A(17, strcmp(issuer, g_pub) == 0);
    tc_response_free(&r);

    // The server's document, from the issuer as RFC 8414 section 3.1 builds it (the well-known segment inserted
    // between the host and the issuer's path).
    snprintf(url, sizeof url, "%s/.well-known/oauth-authorization-server%s", g_origin, issuer + strlen(g_origin));
    A(17, rqu("GET", url, NULL, NULL, &r) == 200);
    A(17, jis(&r, "issuer", g_pub));
    char authz_ep[700], token_ep[700], reg_ep[700], revoke_ep[700];
    jstr(&r, "authorization_endpoint", authz_ep, sizeof authz_ep);
    jstr(&r, "token_endpoint", token_ep, sizeof token_ep);
    jstr(&r, "registration_endpoint", reg_ep, sizeof reg_ep);
    jstr(&r, "revocation_endpoint", revoke_ep, sizeof revoke_ep);
    snprintf(v, sizeof v, "%s/authorize", g_pub);
    A(17, strcmp(authz_ep, v) == 0);
    snprintf(v, sizeof v, "%s/token", g_pub);
    A(17, strcmp(token_ep, v) == 0);
    tc_response_free(&r);

    // Registration, at the endpoint it named.
    flow fl;
    memset(&fl, 0, sizeof fl);
    const char *reg_body =
        "{\"redirect_uris\":[\"" REDIRECT "\"],\"client_name\":\"Prefix Client\",\"token_endpoint_auth_method\":\"none\","
        "\"grant_types\":[\"authorization_code\",\"refresh_token\"],\"response_types\":[\"code\"]}";
    A(17, rqu("POST", reg_ep, JSONCT, reg_body, &r) == 201);
    jstr(&r, "client_id", fl.client_id, sizeof fl.client_id);
    A(17, strlen(fl.client_id) == 24);
    tc_response_free(&r);

    // The authorization request at the endpoint it named; the page's form posts to the same endpoint.
    {
        form f;
        f_init(&f);
        f_add(&f, "response_type", "code");
        f_add(&f, "client_id", fl.client_id);
        f_add(&f, "redirect_uri", REDIRECT);
        f_add(&f, "code_challenge", CHALLENGE);
        f_add(&f, "code_challenge_method", "S256");
        f_add(&f, "scope", "mcp");
        f_add(&f, "resource", resource);
        f_add(&f, "state", "prefix-state");
        const int n = snprintf(url, sizeof url, "%s?%s", authz_ep, f_str(&f));
        f_free(&f);
        A(17, n > 0 && (size_t)n < sizeof url);
    }
    A(17, rqu("GET", url, NULL, NULL, &r) == 200);
    char action[700];
    form_action(&r, action, sizeof action);
    A(17, strcmp(action, authz_ep) == 0);
    if (strcmp(action, authz_ep) != 0) fprintf(stderr, "(17) login form action \"%s\", advertised endpoint \"%s\"\n", action, authz_ep);
    take_page(&fl, &r);
    tc_response_free(&r);

    // The login post goes where the page said, and so does the consent post.
    {
        form f;
        f_init(&f);
        for (int i = 0; i < N_FIELDS; i++) f_add(&f, FIELD_KEYS[i], fl.fields[i]);
        f_add(&f, "csrf", fl.csrf);
        f_add(&f, "username", OWNER);
        f_add(&f, "password", PASSWORD);
        f_add(&f, "step", "login");
        int st = rqu("POST", action, FORM, f_str(&f), &r);
        f_free(&f);
        A(17, st == 200);
        A(17, body_has(&r, "Allow access?"));
        form_action(&r, v, sizeof v);
        A(17, strcmp(v, authz_ep) == 0);
        take_page(&fl, &r);
        tc_response_free(&r);
        f_init(&f);
        for (int i = 0; i < N_FIELDS; i++) f_add(&f, FIELD_KEYS[i], fl.fields[i]);
        f_add(&f, "csrf", fl.csrf);
        f_add(&f, "step", "consent");
        f_add(&f, "user", fl.user);
        f_add(&f, "decision", "allow");
        st = rqu("POST", v, FORM, f_str(&f), &r);
        f_free(&f);
        A(17, st == 302);
        loc_param(&r, "code", fl.code, sizeof fl.code);
        A(17, strlen(fl.code) == 43);
        loc_param(&r, "iss", v, sizeof v);
        A(17, strcmp(v, g_pub) == 0);
        tc_response_free(&r);
    }

    // The tokens, at the endpoint it named.
    {
        form f;
        f_init(&f);
        f_add(&f, "grant_type", "authorization_code");
        f_add(&f, "code", fl.code);
        f_add(&f, "redirect_uri", REDIRECT);
        f_add(&f, "code_verifier", VERIFIER);
        f_add(&f, "client_id", fl.client_id);
        f_add(&f, "resource", resource);
        int st = rqu("POST", token_ep, FORM, f_str(&f), &r);
        f_free(&f);
        A(17, st == 200);
        jstr(&r, "access_token", fl.access, sizeof fl.access);
        jstr(&r, "refresh_token", fl.refresh, sizeof fl.refresh);
        tc_response_free(&r);
    }
    A(17, fl.access[0] != 0 && fl.refresh[0] == 'o');

    // A tool call at the resource the document named.
    {
        char hdr[2600];
        snprintf(hdr, sizeof hdr, JSONCT "Accept: application/json, text/event-stream\r\nAuthorization: Bearer %s\r\n", fl.access);
        A(17, rqu("POST", resource, hdr, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"add_todo\","
                  "\"arguments\":{\"text\":\"behind a prefix\"}}}", &r) == 200);
        A(17, jis(&r, "result.content.0.text", "added"));
        tc_response_free(&r);
        A(17, rqu("POST", resource, hdr, "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\",\"params\":{\"name\":\"list_todos\","
                  "\"arguments\":{}}}", &r) == 200);
        A(17, body_has(&r, "behind a prefix"));
        tc_response_free(&r);
    }

    // Refresh, then revoke, at the endpoints it named.
    {
        form f;
        f_init(&f);
        f_add(&f, "grant_type", "refresh_token");
        f_add(&f, "refresh_token", fl.refresh);
        f_add(&f, "client_id", fl.client_id);
        int st = rqu("POST", token_ep, FORM, f_str(&f), &r);
        f_free(&f);
        A(17, st == 200);
        jstr(&r, "access_token", fl.access, sizeof fl.access);
        jstr(&r, "refresh_token", fl.refresh, sizeof fl.refresh);
        tc_response_free(&r);
        A(17, fl.refresh[0] == 'o' && fl.access[0] != 0);
        f_init(&f);
        f_add(&f, "token", fl.refresh);
        f_add(&f, "client_id", fl.client_id);
        st = rqu("POST", revoke_ep, FORM, f_str(&f), &r);
        f_free(&f);
        A(17, st == 200);
        tc_response_free(&r);
        char hdr[2600];
        snprintf(hdr, sizeof hdr, JSONCT "Accept: application/json, text/event-stream\r\nAuthorization: Bearer %s\r\n", fl.access);
        A(17, rqu("POST", resource, hdr, INIT, &r) == 401);
        A(17, header_has(&r, "WWW-Authenticate", "error=\"invalid_token\""));
        challenge_metadata(&r, v, sizeof v);
        A(17, strcmp(v, prm_url) == 0);   // the same pointer as the first 401
        tc_response_free(&r);
    }

    // The proxy saw only what a deployment forwards: no URL left the prefix, and the two inserted well-known paths
    // went through unchanged.
    for (int i = 0; i < 4 && i < atomic_load(&g_px.refused); i++) fprintf(stderr, "(17) refused by the proxy: %s\n", g_px.refused_path[i]);
    A(17, atomic_load(&g_px.refused) == 0);
    A(17, atomic_load(&g_px.unchanged) == 2);
    A(17, atomic_load(&g_px.stripped) == 11);

    server_stop();
    px_stop();
    char p[300];
    snprintf(p, sizeof p, "%s/todo.sqlite", g_dbdir);
    unlink(p);
    snprintf(p, sizeof p, "%s/todo.sqlite-wal", g_dbdir);
    unlink(p);
    snprintf(p, sizeof p, "%s/todo.sqlite-shm", g_dbdir);
    unlink(p);
    rmdir(g_dbdir);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: smoke_mcp_todo <cbase>\n");
        return 2;
    }
    g_bin = argv[1];
    signal(SIGPIPE, SIG_IGN);
    T_RUN(the_whole_trip);
    T_RUN(the_trip_behind_a_prefix);
    return T_DONE();
}
