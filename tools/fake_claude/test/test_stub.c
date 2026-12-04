/* test_stub: fake_claude against a stub server that plays a connector's server well, and in each case one thing wrong.
 *
 *   test_stub <build/fake_claude>
 *
 * The stub is the oracle for what the fake sends (it checks the authorization request's parameters, the PKCE proof,
 * the Origin and the cookie of the form posts, the token request's fields, the protocol header of the MCP calls), so a
 * fake that left one out fails the baseline. Each case then breaks one thing the server does and asserts the fake
 * fails at the step that owns it, naming what it expected; a few cases are legal variations the fake must accept.
 * The stub lives under /stub on its origin, so its issuer has a path and every well-known URL is the inserted form;
 * a root-absolute URL in a page is a URL outside the issuer.
 *
 * A case is { mode, extra arguments, the step it must fail at (NULL: it must pass), text the output must hold }. */
#define _POSIX_C_SOURCE 200809L
#include "harness.h"

#include "../../../lib/b64/b64.h"
#include "../../../lib/sha256.h"

#define REDIRECT "https://claude.ai/api/mcp/auth_callback"
#define CSRF_RAW "a&b<c>\"d'e"
#define CSRF_ESC "a&amp;b&lt;c&gt;&quot;d&#39;e"

static struct {
    const char *mode;
    int port;
    char origin[64], issuer[96];
    char challenge[64];   /* the PKCE challenge of the authorization request */
    char state[64];       /* its state, remembered between the GET and the posts */
} G;

static bool m(const char *x) { return strcmp(G.mode, x) == 0; }

/* ---- tokens ---- */

typedef struct { char tok[24]; bool refresh, alive, spent; } tk;
static tk T[64];
static int nT, serial;

static tk *tk_find(const char *s, bool refresh) {
    for (int i = 0; i < nT; i++)
        if (T[i].refresh == refresh && strcmp(T[i].tok, s) == 0) return &T[i];
    return NULL;
}

static void tk_add(char *out, bool refresh, bool alive) {
    if (nT == 64) { strcpy(out, "none"); return; }
    snprintf(T[nT].tok, sizeof T[nT].tok, "%s%d", refresh ? "RT" : "AT", serial);
    T[nT].refresh = refresh;
    T[nT].alive = alive;
    T[nT].spent = false;
    strcpy(out, T[nT].tok);
    nT++;
}

static void new_pair(char *at, char *rt) {
    serial++;
    tk_add(at, false, !m("new_access_dead") || serial == 1);
    tk_add(rt, true, true);
}

/* ---- the wire ---- */

static void respond(int fd, int status, const char *ct, const char *extra, const char *body) {
    char head[1500];
    int n = snprintf(head, sizeof head, "HTTP/1.1 %d X\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n%s\r\n", status, ct, strlen(body),
                     extra ? extra : "");
    if (n > 0 && (size_t)n < sizeof head) send(fd, head, (size_t)n, MSG_NOSIGNAL);
    send(fd, body, strlen(body), MSG_NOSIGNAL);
}

static void json(int fd, int status, const char *body) { respond(fd, status, "application/json", NULL, body); }

static bool form_get(const char *body, const char *key, char *out, size_t cap) {
    size_t kl = strlen(key);
    for (const char *q = body; *q;) {
        size_t n = strcspn(q, "&");
        if (n > kl && strncmp(q, key, kl) == 0 && q[kl] == '=') return fc_pct_decode(q + kl + 1, n - kl - 1, out, cap);
        q += n + (q[n] == '&');
    }
    if (cap) out[0] = 0;
    return false;
}

static bool hdr_get(const char *head, const char *name, char *out, size_t cap) {
    size_t nl = strlen(name);
    for (const char *l = strstr(head, "\r\n"); l; l = strstr(l + 2, "\r\n")) {
        if (strncasecmp(l + 2, name, nl) == 0 && l[2 + nl] == ':') {
            const char *v = l + 3 + nl;
            while (*v == ' ') v++;
            size_t n = strcspn(v, "\r\n");
            if (n + 1 > cap) return false;
            memcpy(out, v, n);
            out[n] = 0;
            return true;
        }
    }
    return false;
}

/* The scope an honest connector asks for, given what this mode advertises. */
static const char *expected_scope(void) {
    if (m("prm_scopes_only")) return m("scope_without_offline") ? "mcp other" : "mcp other offline_access";
    return m("scope_without_offline") ? "mcp" : "mcp offline_access";
}

/* ---- discovery and registration ---- */

static void answer_prm(int fd) {
    char b[600];
    snprintf(b, sizeof b, "{\"resource\":\"%s/%s\",\"authorization_servers\":[%s%s%s],\"scopes_supported\":[\"mcp\"%s]}", G.issuer,
             m("bad_resource") ? "other" : "mcp", m("no_as") ? "" : "\"", m("no_as") ? "" : G.issuer, m("no_as") ? "" : "\"",
             m("prm_has_more") || m("prm_scopes_only") ? ",\"other\"" : "");
    respond(fd, 200, m("prm_text_plain") ? "text/plain" : "application/json", NULL, b);
}

static void answer_as(int fd) {
    char b[1800];
    const char *token_ep = m("ep_outside") ? G.origin : G.issuer;
    snprintf(b, sizeof b,
             "{\"issuer\":\"%s\",\"authorization_endpoint\":\"%s/authorize\",\"token_endpoint\":\"%s%s/token\",\"registration_endpoint\":\"%s/register\","
             "%s\"code_challenge_methods_supported\":[%s],\"scopes_supported\":[\"mcp\"%s],"
             "\"authorization_response_iss_parameter_supported\":%s,\"token_endpoint_auth_methods_supported\":[\"none\"]}",
             m("as_issuer") ? G.origin : G.issuer, G.issuer, token_ep, m("ep_outside") ? "" : "", G.issuer,
             m("no_revocation_endpoint") ? "" : "\"revocation_endpoint\":\"", m("no_s256") ? "\"plain\"" : "\"S256\"",
             m("scope_without_offline") ? "" : ",\"offline_access\"", m("iss_unadvertised") ? "false" : "true");
    /* the revocation endpoint's URL, when there is one, is spliced in after its key */
    if (!m("no_revocation_endpoint")) {
        char fix[1900];
        const char *k = strstr(b, "\"revocation_endpoint\":\"");
        size_t pre = (size_t)(k - b) + strlen("\"revocation_endpoint\":\"");
        snprintf(fix, sizeof fix, "%.*s%s/revoke\",%s", (int)pre, b, G.issuer, b + pre);
        json(fd, 200, fix);
        return;
    }
    json(fd, 200, b);
}

static void answer_register(int fd, const char *head, const char *body) {
    char ct[100];
    bool ok = hdr_get(head, "Content-Type", ct, sizeof ct) && strncmp(ct, "application/json", 16) == 0;
    ok = ok && strstr(body, "\"client_name\":\"Claude\"") && strstr(body, "\"redirect_uris\":[\"" REDIRECT "\"]");
    ok = ok && strstr(body, "\"grant_types\":[\"authorization_code\",\"refresh_token\"]") && strstr(body, "\"response_types\":[\"code\"]");
    ok = ok && strstr(body, "\"token_endpoint_auth_method\":\"none\"");
    if (!ok || m("register_400")) { json(fd, m("register_400") ? 400 : 400, "{\"error\":\"invalid_client_metadata\"}"); return; }
    char b[500];
    snprintf(b, sizeof b, "{%s\"client_name\":\"Claude\",\"redirect_uris\":[%s],\"token_endpoint_auth_method\":\"%s\"}",
             m("register_no_id") ? "" : m("register_empty_id") ? "\"client_id\":\"\"," : "\"client_id\":\"c_stub\",", m("register_no_redirect_echo") ? "" : "\"" REDIRECT "\"",
             m("register_auth_basic") ? "client_secret_basic" : "none");
    json(fd, 201, b);
}

/* ---- the authorization pages ---- */

static void send_page(int fd, int status, const char *action, bool consent, const char *error, const char *extra) {
    char body[6000];
    size_t n = 0;
    n += (size_t)snprintf(body + n, sizeof body - n, "<!doctype html><html><head><style>p{margin:0}</style></head><body>\n");
    if (m("page_script")) n += (size_t)snprintf(body + n, sizeof body - n, "<script>alert(1)</script>\n");
    if (error) n += (size_t)snprintf(body + n, sizeof body - n, "<p class=\"error\" role=\"alert\">%s</p>\n", error);
    if (m("page_noform")) {
        snprintf(body + n, sizeof body - n, "<p>no form here</p>\n</body></html>\n");
        respond(fd, status, "text/html; charset=utf-8", extra, body);
        return;
    }
    /* A commented-out form comes first (with a '>' before it, so a reader that skips the comment's tag only is caught): it must not be read. */
    n += (size_t)snprintf(body + n, sizeof body - n, "<!-- a > b <form method=\"post\" action=\"/never\"><input type=\"hidden\" name=\"evil\" value=\"1\"> -->\n<form method=\"post\" action=\"%s\">\n", action);
    n += (size_t)snprintf(body + n, sizeof body - n,
                          "<input type=\"hidden\" name=\"client_id\" value=\"c_stub\">\n"
                          "<input type=\"hidden\" name=\"csrf\" value=\"" CSRF_ESC "\">\n"
                          "<input type='hidden' name=state value=\"%s\">\n",
                          G.state);
    if (consent) {
        n += (size_t)snprintf(body + n, sizeof body - n,
                              "<input type=\"hidden\" name=\"step\" value=\"consent\">\n"
                              "<button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button>"
                              "<button type=\"submit\" name=\"decision\" value=\"allow\">Allow</button>\n");
    } else {
        n += (size_t)snprintf(body + n, sizeof body - n,
                              "<input id=\"username\" name=\"username\" type=\"text\" required>\n"
                              "<input id=\"password\" name=\"password\" type=\"password\" required>\n"
                              "<button type=\"submit\" name=\"step\" value=\"login\">Sign in</button>\n");
    }
    snprintf(body + n, sizeof body - n, "</form>\n</body></html>\n");
    respond(fd, status, "text/html; charset=utf-8", extra, body);
}

static void answer_authorize_get(int fd, const char *query) {
    char v[600], want[160];
    bool ok = form_get(query, "response_type", v, sizeof v) && strcmp(v, "code") == 0;
    ok = ok && form_get(query, "client_id", v, sizeof v) && strcmp(v, "c_stub") == 0;
    ok = ok && form_get(query, "redirect_uri", v, sizeof v) && strcmp(v, REDIRECT) == 0;
    ok = ok && form_get(query, "code_challenge_method", v, sizeof v) && strcmp(v, "S256") == 0;
    ok = ok && form_get(query, "code_challenge", G.challenge, sizeof G.challenge) && strlen(G.challenge) == 43;
    snprintf(want, sizeof want, "%s/mcp", G.issuer);
    ok = ok && form_get(query, "resource", v, sizeof v) && strcmp(v, want) == 0;
    ok = ok && form_get(query, "scope", v, sizeof v) && strcmp(v, expected_scope()) == 0;
    ok = ok && form_get(query, "state", G.state, sizeof G.state) && strlen(G.state) == 22;
    if (!ok) {
        respond(fd, 400, "text/html", NULL, "<p>bad authorization request</p>");
        return;
    }
    char action[200];
    if (m("action_root")) snprintf(action, sizeof action, "/authorize");
    else if (m("action_sibling")) snprintf(action, sizeof action, "%s/stubby/authorize", G.origin);
    else if (m("action_other_host")) snprintf(action, sizeof action, "//evil.example/authorize");
    else if (m("action_relative")) snprintf(action, sizeof action, "authorize");
    else snprintf(action, sizeof action, "%s/authorize", G.issuer);
    send_page(fd, 200, action, false, NULL, "Set-Cookie: sid=abc123; Path=/; HttpOnly\r\n");
}

static void percent_encode(const char *s, char *out, size_t cap) {
    size_t k = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p && k + 4 < cap; p++) {
        if ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') || *p == '-' || *p == '.') out[k++] = (char)*p;
        else k += (size_t)snprintf(out + k, cap - k, "%%%02X", *p);
    }
    out[k] = 0;
}

static void answer_authorize_post(int fd, const char *head, const char *body) {
    char v[600], origin[200], cookie[200];
    if (!hdr_get(head, "Origin", origin, sizeof origin) || strcmp(origin, G.origin) != 0) { respond(fd, 403, "text/plain", NULL, "bad origin"); return; }
    if (!hdr_get(head, "Cookie", cookie, sizeof cookie) || strstr(cookie, "sid=abc123") == NULL) { respond(fd, 403, "text/plain", NULL, "no cookie"); return; }
    if (!form_get(body, "csrf", v, sizeof v) || strcmp(v, CSRF_RAW) != 0) { respond(fd, 403, "text/plain", NULL, "bad csrf"); return; }
    if (strstr(body, "evil=")) { respond(fd, 400, "text/plain", NULL, "a field of the commented-out form"); return; }
    char st[64], step[32], decision[32];
    if (!form_get(body, "state", st, sizeof st) || strcmp(st, G.state) != 0) { respond(fd, 400, "text/plain", NULL, "state"); return; }
    form_get(body, "step", step, sizeof step);
    form_get(body, "decision", decision, sizeof decision);
    if (strcmp(step, "login") == 0) {
        char u[64], p[64];
        form_get(body, "username", u, sizeof u);
        form_get(body, "password", p, sizeof p);
        if (m("login_200") || strcmp(u, "stubby") != 0 || strcmp(p, "stubpw") != 0) {
            send_page(fd, m("login_200") ? 200 : 401, "authorize", false, "Wrong username or password", NULL);
            return;
        }
        send_page(fd, 200, m("action_root_consent") ? "/authorize" : "authorize", true, NULL, NULL);
        return;
    }
    if (strcmp(step, "consent") == 0 && decision[0]) {
        bool deny = strcmp(decision, "deny") == 0 && !m("deny_gives_code");
        const char *loc_base = m("consent_wrong_redirect") ? "https://claude.ai/api/mcp/auth_callback2" : REDIRECT;
        char enc[200], iss_part[300] = "", loc[900];
        percent_encode(m("bad_iss") ? "http://evil.example" : G.issuer, enc, sizeof enc);
        if (!m("no_iss") && !m("iss_unadvertised")) snprintf(iss_part, sizeof iss_part, "&iss=%s", enc);
        const char *state = m("state_mismatch") || (deny && m("deny_other_state")) ? "other-state-other-state" : st;
        if (deny) snprintf(loc, sizeof loc, "%s?error=access_denied&state=%s%s", loc_base, state, iss_part);
        else if (m("allow_gives_error")) snprintf(loc, sizeof loc, "%s?error=server_error&state=%s%s", loc_base, state, iss_part);
        else if (m("no_code")) snprintf(loc, sizeof loc, "%s?state=%s%s", loc_base, state, iss_part);
        else snprintf(loc, sizeof loc, "%s?code=CODE1&state=%s%s", loc_base, state, iss_part);
        char extra[1000];
        snprintf(extra, sizeof extra, "Location: %s\r\n", loc);
        respond(fd, m("consent_200") ? 200 : 302, "text/plain", extra, "");
        return;
    }
    respond(fd, 400, "text/plain", NULL, "step");
}

/* ---- tokens and revocation ---- */

static void token_json(int fd, const char *at, const char *rt) {
    char b[700];
    snprintf(b, sizeof b, "{\"access_token\":\"%s\",\"token_type\":\"%s\",%s%s\"scope\":\"mcp\"%s}", at, m("token_type_mac") ? "mac" : "Bearer",
             m("no_expires") ? "" : m("expires_zero") ? "\"expires_in\":0," : "\"expires_in\":3600,", m("no_refresh_token") ? "" : "\"refresh_token\":\"", "");
    if (!m("no_refresh_token")) {
        char fix[800];
        const char *k = strstr(b, "\"refresh_token\":\"");
        size_t pre = (size_t)(k - b) + strlen("\"refresh_token\":\"");
        snprintf(fix, sizeof fix, "%.*s%s\",%s", (int)pre, b, rt, b + pre);
        respond(fd, 200, "application/json", "Cache-Control: no-store\r\n", fix);
        return;
    }
    respond(fd, 200, "application/json", "Cache-Control: no-store\r\n", b);
}

static void answer_token(int fd, const char *body) {
    char gt[40], v[600], at[24], rt[24];
    form_get(body, "grant_type", gt, sizeof gt);
    if (m("token_400")) { json(fd, 400, "{\"error\":\"invalid_request\"}"); return; }
    if (strcmp(gt, "authorization_code") == 0) {
        char want[160], proof[64];
        bool ok = form_get(body, "code", v, sizeof v) && strcmp(v, "CODE1") == 0;
        ok = ok && form_get(body, "redirect_uri", v, sizeof v) && strcmp(v, REDIRECT) == 0;
        ok = ok && form_get(body, "client_id", v, sizeof v) && strcmp(v, "c_stub") == 0;
        snprintf(want, sizeof want, "%s/mcp", G.issuer);
        ok = ok && form_get(body, "resource", v, sizeof v) && strcmp(v, want) == 0;
        ok = ok && form_get(body, "code_verifier", v, sizeof v) && strlen(v) == 43;
        if (ok) {
            uint8_t dg[SHA256_DIGEST_LEN];
            sha256(v, strlen(v), dg);
            ok = b64url_encode(dg, sizeof dg, proof, sizeof proof) > 0 && strcmp(proof, G.challenge) == 0;
        }
        if (!ok) { json(fd, 400, "{\"error\":\"invalid_grant\"}"); return; }
        new_pair(at, rt);
        token_json(fd, at, rt);
        return;
    }
    if (strcmp(gt, "refresh_token") == 0) {
        char tokstr[40];
        bool ok = form_get(body, "client_id", v, sizeof v) && strcmp(v, "c_stub") == 0 && form_get(body, "refresh_token", tokstr, sizeof tokstr);
        tk *t = ok ? tk_find(tokstr, true) : NULL;
        bool reuse_ok = m("no_rotation");
        if (!t || !t->alive || (t->spent && !reuse_ok)) { json(fd, 400, "{\"error\":\"invalid_grant\"}"); return; }
        t->spent = true;
        new_pair(at, rt);
        token_json(fd, at, m("refresh_same") ? tokstr : rt);
        return;
    }
    json(fd, 400, "{\"error\":\"unsupported_grant_type\"}");
}

static void answer_revoke(int fd, const char *body) {
    char v[40];
    if (m("revoke_500")) { respond(fd, 500, "text/plain", NULL, "boom"); return; }
    if (form_get(body, "token", v, sizeof v)) {
        for (int i = 0; i < nT; i++) {
            if (T[i].refresh && !m("revoke_refresh_alive")) T[i].alive = false;
            if (!T[i].refresh && !m("revoke_access_alive")) T[i].alive = false;
        }
    }
    respond(fd, 200, "text/plain", "Cache-Control: no-store\r\n", "");
}

/* ---- the MCP endpoint ---- */

static int rpc_id(const char *body) {
    const char *p = strstr(body, "\"id\":");
    int64_t v = 0;
    if (p) {
        p += 5;
        num_parse_i64(p, strspn(p, "0123456789"), 0, 1000000, &v);
    }
    return (int)v;
}

static void answer_mcp(int fd, const char *head, const char *body) {
    char auth[100], chall[500];
    bool has = hdr_get(head, "Authorization", auth, sizeof auth) && strncmp(auth, "Bearer ", 7) == 0;
    tk *t = has ? tk_find(auth + 7, false) : NULL;
    if (!t || !t->alive) {
        const char *rm = "resource_metadata=\"%s/.well-known/oauth-protected-resource/stub/mcp\"";
        char rmv[200], sc[40] = "";
        snprintf(rmv, sizeof rmv, rm, G.origin);
        if (!m("no_challenge_scope") && !m("prm_scopes_only")) snprintf(sc, sizeof sc, ", scope=\"mcp\"");
        if (m("no_rm")) snprintf(chall, sizeof chall, "WWW-Authenticate: Bearer realm=\"stub\"\r\n");
        else if (m("rm_not_first")) snprintf(chall, sizeof chall, "WWW-Authenticate: Bearer error_resource_metadata=\"%s/x\", %s%s\r\n", G.origin, rmv, sc);
        else snprintf(chall, sizeof chall, "WWW-Authenticate: Bearer %s%s\r\n", rmv, sc);
        if (m("no_challenge_header")) chall[0] = 0;
        respond(fd, m("challenge_200") ? 200 : 401, "text/plain", chall, "unauthorized");
        return;
    }
    int id = m("mcp_bad_id") ? 99 : rpc_id(body);
    char out[700], ver[40];
    if (strstr(body, "\"method\":\"initialize\"")) {
        snprintf(out, sizeof out, "{\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"protocolVersion\":\"2025-06-18\",\"serverInfo\":{\"name\":\"stub\",\"version\":\"1\"},\"capabilities\":{}}}", id);
    } else if (strstr(body, "\"method\":\"notifications/initialized\"")) {
        respond(fd, 202, "text/plain", NULL, "");
        return;
    } else {
        if (!hdr_get(head, "MCP-Protocol-Version", ver, sizeof ver) || strcmp(ver, "2025-06-18") != 0) {
            respond(fd, 400, "text/plain", NULL, "MCP-Protocol-Version");
            return;
        }
        if (strstr(body, "\"method\":\"tools/list\"")) {
            if (m("mcp_error")) snprintf(out, sizeof out, "{\"jsonrpc\":\"2.0\",\"id\":%d,\"error\":{\"code\":-32601,\"message\":\"no\"}}", id);
            else if (m("mcp_no_tools")) snprintf(out, sizeof out, "{\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{}}", id);
            else snprintf(out, sizeof out, "{\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"tools\":[{\"name\":\"echo\"}]}}", id);
        } else {
            snprintf(out, sizeof out, "{\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"echoed\\nline\"}],\"isError\":%s}}", id,
                     m("mcp_is_error") ? "true" : "false");
        }
    }
    if (m("mcp_sse")) {
        char ev[900];
        snprintf(ev, sizeof ev, "event: message\ndata: %s\n\n", out);
        respond(fd, 200, "text/event-stream", NULL, ev);
    } else {
        json(fd, 200, out);
    }
}

/* ---- dispatch ---- */

static void serve_one(int cfd) {
    static char buf[16384];
    size_t have = 0, hl = 0, bl = 0;
    for (;;) {
        buf[have] = 0;
        char *he = strstr(buf, "\r\n\r\n");   /* the requests here carry text only */
        if (he) {
            hl = (size_t)(he - buf) + 4;
            char v[40];
            char saved = buf[hl - 2];
            buf[hl - 2] = 0;   /* the head as a string; the body follows */
            if (hdr_get(buf, "Content-Length", v, sizeof v)) {
                int64_t n = 0;
                if (num_parse_i64(v, strlen(v), 0, 8192, &n)) bl = (size_t)n;
            }
            buf[hl - 2] = saved;
            if (have >= hl + bl) break;
        }
        struct pollfd p = { cfd, POLLIN, 0 };
        if (poll(&p, 1, 5000) <= 0 || have + 1 >= sizeof buf) return;
        ssize_t n = recv(cfd, buf + have, sizeof buf - 1 - have, 0);
        if (n <= 0) return;
        have += (size_t)n;
    }
    buf[have] = 0;
    char method[8], target[1500];
    char *sp = strchr(buf, ' ');
    char *sp2 = sp ? strchr(sp + 1, ' ') : NULL;
    if (!sp || !sp2 || (size_t)(sp - buf) >= sizeof method || (size_t)(sp2 - sp - 1) >= sizeof target) return;
    memcpy(method, buf, (size_t)(sp - buf));
    method[sp - buf] = 0;
    memcpy(target, sp + 1, (size_t)(sp2 - sp - 1));
    target[sp2 - sp - 1] = 0;
    char *query = strchr(target, '?');
    if (query) *query++ = 0;
    const char *head = buf, *body = buf + hl;
    bool get = strcmp(method, "GET") == 0, post = strcmp(method, "POST") == 0;
    if (get && strcmp(target, "/.well-known/oauth-protected-resource/stub/mcp") == 0) answer_prm(cfd);
    else if (get && strcmp(target, "/.well-known/oauth-authorization-server/stub") == 0 && !m("no_inserted") && !m("as_404_both")) answer_as(cfd);
    else if (get && strcmp(target, "/stub/.well-known/oauth-authorization-server") == 0 && !m("as_404_both")) answer_as(cfd);
    else if (post && strcmp(target, "/stub/register") == 0) answer_register(cfd, head, body);
    else if (get && strcmp(target, "/stub/authorize") == 0) answer_authorize_get(cfd, query ? query : "");
    else if (post && strcmp(target, "/stub/authorize") == 0) answer_authorize_post(cfd, head, body);
    else if (post && strcmp(target, "/stub/token") == 0) answer_token(cfd, body);
    else if (post && strcmp(target, "/stub/revoke") == 0) answer_revoke(cfd, body);
    else if (post && strcmp(target, "/stub/mcp") == 0) answer_mcp(cfd, head, body);
    else respond(cfd, 404, "text/plain", NULL, "not found");
}

/* A stub in a child process, in mode `mode`; its pid, and G.port set. */
static pid_t stub_start(const char *mode) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t n = sizeof a;
    if (lfd < 0 || bind(lfd, (struct sockaddr *)&a, sizeof a) != 0 || listen(lfd, 16) != 0 || getsockname(lfd, (struct sockaddr *)&a, &n) != 0) return -1;
    G.mode = mode;
    G.port = ntohs(a.sin_port);
    snprintf(G.origin, sizeof G.origin, "http://127.0.0.1:%d", G.port);
    snprintf(G.issuer, sizeof G.issuer, "%s/stub", G.origin);
    pid_t pid = fork();
    if (pid == 0) {
        for (;;) {
            int c = accept(lfd, NULL, NULL);
            if (c < 0) _exit(0);
            serve_one(c);
            close(c);
        }
    }
    close(lfd);
    return pid;
}

typedef struct {
    const char *mode;
    const char *extra;   /* one more option, or NULL (an option with its value is two cases' worth; kept to "--consent deny") */
    const char *step;    /* the step it must fail at, NULL for a pass */
    const char *text;    /* what the output must hold */
} stub_case;

#define PASS NULL
static const stub_case CASES[] = {
    /* the baseline and the variations a server may legally make */
    { "ok", NULL, PASS, "ok mcp: call echo: echoed line" },
    { "ok", NULL, PASS, "ok mcp: tools/list: echo" },
    { "ok", NULL, PASS, "ok refresh: the spent refresh token is refused (invalid_grant)" },
    { "ok", NULL, PASS, "ok revoke: 200, and a refresh with the revoked token is refused (invalid_grant)" },
    { "ok", NULL, PASS, "ok asmeta: ORIGIN/.well-known/oauth-authorization-server/stub," },
    { "ok", NULL, PASS, "ok revoke: the refresh step spent this session, signing in again for a live one" },
    { "ok", NULL, PASS, "ok login: signed in as stubby" },
    { "no_inserted", NULL, PASS, "ok asmeta: ORIGIN/stub/.well-known/oauth-authorization-server," },
    { "action_relative", NULL, PASS, "form action authorize" },
    { "mcp_sse", NULL, PASS, "ok mcp: call echo: echoed line" },
    { "no_challenge_scope", NULL, PASS, "scope (none)" },
    { "prm_scopes_only", NULL, PASS, "ok resource:" },
    { "prm_has_more", NULL, PASS, "scopes_supported [mcp other]" },
    { "scope_without_offline", NULL, PASS, "offline_access not advertised" },
    { "iss_unadvertised", NULL, PASS, "iss in redirects not advertised" },
    { "rm_not_first", NULL, PASS, "ok challenge:" },
    /* 1 challenge */
    { "challenge_200", NULL, "challenge", "401 for an initialize with no token / 200" },
    { "no_rm", NULL, "challenge", "resource_metadata=" },
    { "no_challenge_header", NULL, "challenge", "no such header" },
    /* 2 resource */
    { "bad_resource", NULL, "resource", "resource equal to the MCP URL" },
    { "prm_text_plain", NULL, "resource", "a JSON content type" },
    { "no_as", NULL, "resource", "authorization_servers with a first entry" },
    /* 3 asmeta */
    { "as_issuer", NULL, "asmeta", "issuer ORIGIN/stub / ORIGIN" },
    { "no_s256", NULL, "asmeta", "S256 in code_challenge_methods_supported" },
    { "ep_outside", NULL, "asmeta", "token_endpoint inside the issuer" },
    { "as_404_both", NULL, "asmeta", "200 from" },
    /* 4 register */
    { "register_400", NULL, "register", "201 from" },
    { "register_no_id", NULL, "register", "a client_id / none" },
    { "register_empty_id", NULL, "register", "a client_id / an empty one" },
    { "register_no_redirect_echo", NULL, "register", "redirect_uris holding" },
    { "register_auth_basic", NULL, "register", "token_endpoint_auth_method none / client_secret_basic" },
    /* 5 authorize */
    { "page_script", NULL, "authorize", "no script" },
    { "page_noform", NULL, "authorize", "a page with a post form" },
    /* 6 login */
    { "action_root", NULL, "login", "a form action inside the issuer ORIGIN/stub / ORIGIN/authorize" },
    { "action_sibling", NULL, "login", "a form action inside the issuer ORIGIN/stub / ORIGIN/stubby/authorize" },
    { "action_other_host", NULL, "login", "a form action that resolves to an http URL" },
    { "login_200", NULL, "login", "200 and the consent page / 200" },
    /* 7 consent */
    { "action_root_consent", NULL, "consent", "a form action inside the issuer" },
    { "consent_wrong_redirect", NULL, "consent", "a redirect to https://claude.ai/api/mcp/auth_callback /" },
    { "consent_200", NULL, "consent", "302 or 303 to the redirect URI / 200" },
    { "allow_gives_error", NULL, "consent", "a redirect with a code after Allow / error=server_error" },
    { "ok", "deny", "consent", "the person denied" },
    { "deny_gives_code", "deny", "consent", "error=access_denied after Deny" },
    { "deny_other_state", "deny", "consent", "the same state on the denial" },
    /* 8 code */
    { "state_mismatch", NULL, "code", "state " },
    { "no_iss", NULL, "code", "iss in the redirect (RFC 9207, advertised) / none" },
    { "bad_iss", NULL, "code", "iss ORIGIN/stub / http://evil.example" },
    { "no_code", NULL, "code", "code in the redirect" },
    /* 9 token */
    { "token_type_mac", NULL, "token", "token_type Bearer / mac" },
    { "no_expires", NULL, "token", "expires_in a positive integer" },
    { "expires_zero", NULL, "token", "expires_in a positive integer" },
    { "no_refresh_token", NULL, "token", "a refresh_token / none" },
    { "token_400", NULL, "token", "200 from" },
    /* 10 mcp */
    { "mcp_bad_id", NULL, "mcp", "id 1 in the answer" },
    { "mcp_error", NULL, "mcp", "a JSON-RPC error" },
    { "mcp_no_tools", NULL, "mcp", "result.tools, an array" },
    { "mcp_is_error", NULL, "mcp", "isError true: echoed line" },
    /* 11 refresh */
    { "no_rotation", NULL, "refresh", "the spent refresh token refused" },
    { "refresh_same", NULL, "refresh", "a rotated refresh token" },
    { "new_access_dead", NULL, "refresh", "200 at the MCP endpoint with the new access token / 401" },
    /* 12 revoke */
    { "revoke_500", NULL, "revoke", "200 from the revocation endpoint / 500" },
    { "revoke_refresh_alive", NULL, "revoke", "a refresh after the revoke refused" },
    { "revoke_access_alive", NULL, "revoke", "401 at the MCP endpoint after the revoke / 200" },
    { "no_revocation_endpoint", NULL, "revoke", "a revocation_endpoint in the server metadata" },
};

/* The text with ORIGIN replaced by the stub's origin. */
static void expand(const char *t, char *out, size_t cap) {
    size_t n = 0;
    for (const char *p = t; *p && n + 1 < cap;) {
        if (strncmp(p, "ORIGIN", 6) == 0) {
            n += (size_t)snprintf(out + n, cap - n, "%s", G.origin);
            p += 6;
        } else out[n++] = *p++;
    }
    out[n < cap ? n : cap - 1] = 0;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: test_stub <fake_claude>\n");
        return 2;
    }
    static char out[OUT_MAX];
    for (size_t i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        const stub_case *c = &CASES[i];
        pid_t pid = stub_start(c->mode);
        if (pid < 0) { printf("FAIL: a stub did not start\n"); return 1; }
        nT = 0;
        serial = 0;
        char url[100], text[400];
        snprintf(url, sizeof url, "%s/stub/mcp", G.origin);
        const char *extra[] = { "--grace-ms", "0", "--call", "echo", "{\"x\":1}", c->extra ? "--consent" : NULL, c->extra, NULL };
        int rc = run_fake(argv[1], url, "stubby", "stubpw", extra, out, sizeof out);
        kill(pid, SIGTERM);
        waitpid(pid, NULL, 0);
        expand(c->text, text, sizeof text);
        bool right = c->step ? (rc == 1 && failed_at(out, c->step)) : passed(rc, out);
        CHECK(right, "[%s%s%s] %s (exit %d)", c->mode, c->extra ? " " : "", c->extra ? c->extra : "", c->step ? c->step : "PASS", rc);
        CHECK(strstr(out, text), "[%s] the output holds \"%s\"", c->mode, text);
        if (!right || !strstr(out, text)) show(c->mode, out);
    }
    printf(fails ? "test_stub: %d FAILED\n" : "test_stub: ok (%d failed)\n", fails);
    return fails ? 1 : 0;
}
