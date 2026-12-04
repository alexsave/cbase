// oauth_pages.c - the authorization endpoint's pages (oauth_pages.h).
#include "oauth/oauth_pages.h"

#include "b64/b64.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <openssl/sha.h>

// ---- the one escape -------------------------------------------------------------------------

void cb_page_escape(cb_buf *b, const char *s) {
    if (!s) return;
    for (; *s; s++) {
        switch (*s) {
        case '&': cb_buf_puts(b, "&amp;"); break;
        case '<': cb_buf_puts(b, "&lt;"); break;
        case '>': cb_buf_puts(b, "&gt;"); break;
        case '"': cb_buf_puts(b, "&quot;"); break;
        case '\'': cb_buf_puts(b, "&#39;"); break;
        default: cb_buf_putc(b, *s);
        }
    }
}

// ---- the shared parts -----------------------------------------------------------------------

// One stylesheet for every page: the system font, a centered panel, 48 px controls (16 px text, so a phone does not
// zoom into a field), light and dark by the person's setting, and a panel that fills a phone's width.
static const char STYLE[] =
    ":root{color-scheme:light dark;--bg:#f3f4f7;--panel:#fff;--text:#1a1d23;--muted:#555e6b;--line:#cfd4dc;"
    "--accent:#2152d1;--on-accent:#fff;--error:#b3261e;--error-bg:#fdecea;--warn:#7a4a00;--warn-bg:#fff4d6;--warn-line:#e8c26a}"
    "@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--panel:#1a1d24;--text:#eceff4;--muted:#a5aebb;--line:#363c47;"
    "--accent:#7ca3ff;--on-accent:#0b1226;--error:#ff9a91;--error-bg:#3a1b19;--warn:#ffd98a;--warn-bg:#3a2d10;--warn-line:#7a5a1a}}"
    "*{box-sizing:border-box}"
    "body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px;background:var(--bg);"
    "color:var(--text);font:16px/1.5 system-ui,-apple-system,\"Segoe UI\",Roboto,sans-serif}"
    "main{width:100%;max-width:420px;background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:28px 24px}"
    "h1{margin:0 0 6px;font-size:1.5rem;line-height:1.25}"
    "p{margin:0 0 16px}.sub,.muted{color:var(--muted)}"
    "label{display:block;margin:0 0 6px;font-weight:600}"
    "input[type=text],input[type=password]{display:block;width:100%;min-height:48px;margin:0 0 16px;padding:10px 14px;"
    "font:inherit;color:var(--text);background:var(--bg);border:1px solid var(--line);border-radius:10px}"
    "input:focus{outline:3px solid var(--accent);outline-offset:1px}"
    "button{display:block;width:100%;min-height:48px;margin:0 0 10px;padding:10px 16px;font:inherit;font-weight:600;"
    "color:var(--on-accent);background:var(--accent);border:1px solid var(--accent);border-radius:10px;cursor:pointer}"
    "button.secondary{color:var(--text);background:transparent;border-color:var(--line)}"
    "button:focus-visible{outline:3px solid var(--accent);outline-offset:2px}"
    ".error{margin:0 0 16px;padding:10px 14px;color:var(--error);background:var(--error-bg);border-radius:10px;font-weight:600}"
    ".app{margin:0 0 16px;padding:14px;border:1px solid var(--line);border-radius:10px}"
    ".app-name{font-size:1.2rem;font-weight:700;overflow-wrap:anywhere}"
    ".app-host{margin-top:4px;color:var(--muted);overflow-wrap:anywhere}"
    ".app-host strong{color:var(--text)}"
    ".note{margin:0 0 16px;padding:12px 14px;color:var(--warn);background:var(--warn-bg);border:1px solid var(--warn-line);"
    "border-radius:10px}"
    "ul{margin:0 0 20px;padding-left:22px}li{margin:0 0 4px;overflow-wrap:anywhere}"
    ".row{display:flex;gap:10px}.row button{margin:0}"
    "@media (max-width:360px){.row{flex-direction:column-reverse}.row button{margin:0 0 10px}}";

static void head(cb_buf *b, const char *title) {
    cb_buf_puts(b, "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
                   "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
                   "<meta name=\"color-scheme\" content=\"light dark\"><meta name=\"robots\" content=\"noindex\">"
                   "<title>");
    cb_page_escape(b, title);
    cb_buf_puts(b, "</title><style>");
    cb_buf_puts(b, STYLE);
    cb_buf_puts(b, "</style></head><body><main>\n");
}

static void tail(cb_buf *b) { cb_buf_puts(b, "</main></body></html>\n"); }

// ---- the browser client ---------------------------------------------------------------------

// The client: its two inline scripts, one file of the tree (core/src/oauth/oauth_client.html, embedded by cbase.mk, written by
// the client's own build). It is page text with no placeholder in it, so the bytes written into a page are the bytes the policy
// hashed.
extern const char cbase_oauth_client_html[];
extern const unsigned long cbase_oauth_client_html_len;

// The client goes after </main>, where the form it reads has been parsed before it runs.
static void tail_client(cb_buf *b) {
    cb_buf_puts(b, "</main>\n");
    cb_buf_append(b, cbase_oauth_client_html, (size_t)cbase_oauth_client_html_len);
    cb_buf_puts(b, "</body></html>\n");
}

// A CSP source for each <script> element of the client, in order: 'sha256-<base64 of the SHA-256 of the element's text>', the
// bytes between <script> and </script> exactly as the page carries them. Appends to src; the count, which is 0 (and src
// untouched past what it held) for a client with no script, and never more than MAX_CLIENT_SCRIPTS.
#define MAX_CLIENT_SCRIPTS 4
static int client_script_sources(cb_buf *src) {
    static const char OPEN[] = "<script>", CLOSE[] = "</script>";
    int n = 0;
    const char *p = cbase_oauth_client_html;   // NUL-terminated text (tools/embed.c)
    for (;;) {
        const char *a = strstr(p, OPEN);
        if (!a) break;
        a += sizeof OPEN - 1;
        const char *z = strstr(a, CLOSE);
        if (!z || n == MAX_CLIENT_SCRIPTS) return 0;
        uint8_t digest[SHA256_DIGEST_LENGTH];
        char b64[SHA256_DIGEST_LENGTH * 2];
        SHA256((const uint8_t *)a, (size_t)(z - a), digest);
        if (b64_encode(digest, sizeof digest, b64, sizeof b64) <= 0) return 0;
        cb_buf_puts(src, n ? " 'sha256-" : "'sha256-");
        cb_buf_puts(src, b64);
        cb_buf_putc(src, '\'');
        n++;
        p = z + sizeof CLOSE - 1;
    }
    return n;
}

// <input type="hidden" name="..." value="...">: the name is fixed text, the value goes through the escape.
static void hidden(cb_buf *b, const char *name, const char *value) {
    cb_buf_puts(b, "<input type=\"hidden\" name=\"");
    cb_buf_puts(b, name);
    cb_buf_puts(b, "\" value=\"");
    cb_page_escape(b, value);
    cb_buf_puts(b, "\">\n");
}

// <form method="post" action="<the authorization endpoint's URL>">: one place for both pages.
static void form_open(cb_buf *b, const cb_page_view *v) {
    cb_buf_puts(b, "<form method=\"post\" action=\"");
    cb_page_escape(b, v->authorize_url);
    cb_buf_puts(b, "\">\n");
}

// A passkey form's opening tag: the same action, `hidden` until the browser's client shows it, and what the ceremony
// needs as data- attributes (the browser client reads them: client/hosts/*/oauth_login): data-passkey (get or create), the challenge and the
// RP ID; to create, the algorithms, the user handle and the name the authenticator shows.
static void data_attr(cb_buf *b, const char *name, const char *value) {
    cb_buf_puts(b, " data-");
    cb_buf_puts(b, name);
    cb_buf_puts(b, "=\"");
    cb_page_escape(b, value);
    cb_buf_putc(b, '"');
}

static void passkey_form_open(cb_buf *b, const cb_page_view *v, const char *ceremony) {
    cb_buf_puts(b, "<form method=\"post\" action=\"");
    cb_page_escape(b, v->authorize_url);
    cb_buf_putc(b, '"');
    data_attr(b, "passkey", ceremony);
    data_attr(b, "challenge", v->passkey_challenge);
    data_attr(b, "rp-id", v->passkey_rp_id);
    if (strcmp(ceremony, "create") == 0) {
        data_attr(b, "algs", v->passkey_algs);
        data_attr(b, "user-id", v->passkey_user_handle);
        data_attr(b, "user-name", v->username);
    }
    cb_buf_puts(b, " hidden>\n");
}

// The authorization request's fields, as the form carries them back (response_type and the method are the only
// values this server takes, written here so the endpoint reads a POST with the code it reads a GET with).
static void request_fields(cb_buf *b, const cb_page_view *v) {
    hidden(b, "response_type", "code");
    hidden(b, "client_id", v->client_id);
    hidden(b, "redirect_uri", v->redirect_uri);
    hidden(b, "code_challenge", v->code_challenge);
    hidden(b, "code_challenge_method", "S256");
    hidden(b, "resource", v->resource);
    hidden(b, "scope", v->scope);
    hidden(b, "state", v->state);
    hidden(b, "csrf", v->csrf);
}

static void client_name(cb_buf *b, const cb_page_view *v) {
    if (v->client_name && v->client_name[0]) cb_page_escape(b, v->client_name);
    else cb_buf_puts(b, "An application");
}

// The page's error line, when it has one (the login page's refusals; the consent page's passkey that was not added).
static void error_line(cb_buf *b, const cb_page_view *v) {
    if (!v->error || !v->error[0]) return;
    cb_buf_puts(b, "<p class=\"error\" role=\"alert\">");
    cb_page_escape(b, v->error);
    cb_buf_puts(b, "</p>\n");
}

// ---- the login page -------------------------------------------------------------------------

void cb_page_login(cb_buf *out, const cb_page_view *v) {
    head(out, "Sign in");
    cb_buf_puts(out, "<h1>Sign in</h1>\n<p class=\"sub\"><strong>");
    client_name(out, v);
    cb_buf_puts(out, "</strong> is asking to use your account.</p>\n");
    error_line(out, v);
    form_open(out, v);
    request_fields(out, v);
    cb_buf_puts(out,
                "<label for=\"username\">Username</label>\n"
                "<input id=\"username\" name=\"username\" type=\"text\" autocomplete=\"username\" autocapitalize=\"none\" "
                "autocorrect=\"off\" spellcheck=\"false\" required autofocus>\n"
                "<label for=\"password\">Password</label>\n"
                "<input id=\"password\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required>\n"
                "<button type=\"submit\" name=\"step\" value=\"login\">Sign in</button>\n");
    if (v->offer_signup)
        cb_buf_puts(out, "<button type=\"submit\" name=\"step\" value=\"signup\" class=\"secondary\">Create account</button>\n");
    cb_buf_puts(out, "</form>\n");
    if (v->passkeys) {
        // A form of its own (step=passkey), so the password form's required fields never stand in its way.
        passkey_form_open(out, v, "get");
        request_fields(out, v);
        hidden(out, "step", "passkey");
        static const char *const FIELDS[] = { "passkey_id", "passkey_client_data", "passkey_auth_data", "passkey_signature",
                                              "passkey_user_handle" };
        for (size_t i = 0; i < sizeof FIELDS / sizeof FIELDS[0]; i++) hidden(out, FIELDS[i], "");
        cb_buf_puts(out, "<button type=\"submit\" class=\"secondary\">Sign in with a passkey</button>\n</form>\n");
        tail_client(out);
        return;
    }
    tail(out);
}

// ---- the consent page -----------------------------------------------------------------------

typedef struct {
    const char *scope;
    const char *words;
} scope_words;

// What a scope means to the person, in plain words. A scope this server was configured with and has no sentence
// for is shown by its name.
static const scope_words WORDS[] = {
    { "mcp", "Use this service's tools on your behalf" },
};

static void permission_list(cb_buf *b, const char *scope) {
    cb_buf_puts(b, "<ul>\n");
    for (const char *p = scope ? scope : ""; *p;) {
        while (*p == ' ') p++;
        size_t n = strcspn(p, " ");
        if (n == 0) break;
        const char *words = NULL;
        for (size_t i = 0; i < sizeof WORDS / sizeof WORDS[0]; i++)
            if (strlen(WORDS[i].scope) == n && memcmp(WORDS[i].scope, p, n) == 0) words = WORDS[i].words;
        char tok[260];
        size_t m = n < sizeof tok - 1 ? n : sizeof tok - 1;
        memcpy(tok, p, m);
        tok[m] = 0;
        cb_buf_puts(b, "<li>");
        if (words) cb_page_escape(b, words);
        else {
            cb_buf_puts(b, "Permission: ");
            cb_page_escape(b, tok);
        }
        cb_buf_puts(b, "</li>\n");
        p += n;
    }
    cb_buf_puts(b, "<li>Stay signed in until you take this access away</li>\n</ul>\n");
}

void cb_page_consent(cb_buf *out, const cb_page_view *v) {
    head(out, "Allow access?");
    cb_buf_puts(out, "<h1>Allow access?</h1>\n<p class=\"sub\">Signed in as <strong>");
    cb_page_escape(out, v->username);
    cb_buf_puts(out, "</strong></p>\n");
    error_line(out, v);
    cb_buf_puts(out, "<div class=\"app\"><div class=\"app-name\">");
    client_name(out, v);
    cb_buf_puts(out, "</div><div class=\"app-host\">Sends you back to <strong>");
    cb_page_escape(out, v->redirect_host);
    cb_buf_puts(out, "</strong></div></div>\n");
    if (v->localhost)
        cb_buf_puts(out, "<p class=\"note\" role=\"note\"><strong>This application runs on your own computer.</strong> "
                         "Continue only if you started it yourself.</p>\n");
    cb_buf_puts(out, "<p class=\"muted\">It will be able to:</p>\n");
    permission_list(out, v->scope);
    form_open(out, v);
    request_fields(out, v);
    hidden(out, "step", "consent");
    hidden(out, "user", v->user_id);
    cb_buf_puts(out, "<div class=\"row\">"
                     "<button type=\"submit\" name=\"decision\" value=\"deny\" class=\"secondary\">Deny</button>"
                     "<button type=\"submit\" name=\"decision\" value=\"allow\">Allow</button></div>\n"
                     "</form>\n");
    if (v->passkeys && v->offer_passkey_add) {
        passkey_form_open(out, v, "create");
        request_fields(out, v);
        hidden(out, "step", "passkey_add");
        hidden(out, "user", v->user_id);
        hidden(out, "passkey_client_data", "");
        hidden(out, "passkey_attestation", "");
        cb_buf_puts(out, "<button type=\"submit\" class=\"secondary\">Add a passkey for next time</button>\n</form>\n");
        tail_client(out);
        return;
    }
    tail(out);
}

// ---- the error page -------------------------------------------------------------------------

void cb_page_error(cb_buf *out, const char *heading, const char *text) {
    head(out, heading);
    cb_buf_puts(out, "<h1>");
    cb_page_escape(out, heading);
    cb_buf_puts(out, "</h1>\n<p>");
    cb_page_escape(out, text);
    cb_buf_puts(out, "</p>\n");
    tail(out);
}

// ---- the answer -----------------------------------------------------------------------------

// A path byte a CSP source takes as it is: RFC 3986's unreserved, sub-delims but ',' and ';', ':', '@', '/'.
static bool csp_path_byte(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strchr("-._~!$&'()*+=:@/", c) != NULL;
}

// Every check comes first and nothing is written until all have passed, so a refusal leaves src as it was.
bool cb_page_csp_source(cb_buf *src, const cb_redirect *r) {
    static const char HEX[] = "0123456789ABCDEF";
    if (!r || (strcmp(r->scheme, "http") != 0 && strcmp(r->scheme, "https") != 0) || !r->host[0]) return false;
    // The host as parsed: a name or an address, IPv6 in its brackets; redirect.h refused anything else.
    for (const char *h = r->host; *h; h++) {
        unsigned char c = (unsigned char)*h;
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strchr("-.[]:", c))) return false;
    }
    // The port: redirect.h gives 1..65535 or -1 (none); anything else is refused, so the value fits a uint16_t
    // and the buffer holds ":65535" and its NUL, which the compiler can see.
    if (r->port == 0 || r->port < -1 || r->port > 65535) return false;
    cb_buf_puts(src, r->scheme);
    cb_buf_puts(src, "://");
    cb_buf_puts(src, r->host);
    if (r->port > 0) {
        const uint16_t port = (uint16_t)r->port;
        char p[sizeof ":65535"];
        snprintf(p, sizeof p, ":%u", (unsigned)port);
        cb_buf_puts(src, p);
    }
    for (const char *p = r->path; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (csp_path_byte(c) || (c == '%' && isxdigit((unsigned char)p[1]) && isxdigit((unsigned char)p[2]))) {
            cb_buf_putc(src, (char)c);
        } else {
            cb_buf_putc(src, '%');
            cb_buf_putc(src, HEX[c >> 4]);
            cb_buf_putc(src, HEX[c & 15]);
        }
    }
    return true;
}

// One path for every refusal: the source is built apart and joins the policy only when it was built whole.
static bool csp_for(cb_buf *out, const char *redirect_uri, bool client) {
    cb_redirect r;
    cb_buf src, scripts;
    cb_buf_init(&src);
    cb_buf_init(&scripts);
    bool ok = redirect_uri && cb_redirect_parse(redirect_uri, &r) && cb_page_csp_source(&src, &r) && !src.oom;
    // A page that carries the client names its scripts; one whose scripts cannot be named gets the policy with none.
    if (client && ok && (client_script_sources(&scripts) == 0 || scripts.oom)) ok = false;
    if (client && ok) {
        cb_buf_puts(out, CB_PAGE_CSP_BASE "; script-src ");
        cb_buf_puts(out, cb_buf_cstr(&scripts));
        cb_buf_puts(out, CB_PAGE_CSP_CLIENT_TAIL CB_PAGE_CSP_FORM);
    } else {
        cb_buf_puts(out, CB_PAGE_CSP_HEAD);
    }
    if (ok) {
        cb_buf_putc(out, ' ');
        cb_buf_puts(out, cb_buf_cstr(&src));
    }
    cb_buf_puts(out, CB_PAGE_CSP_TAIL);
    cb_buf_free(&src);
    cb_buf_free(&scripts);
    return ok;
}

bool cb_page_csp_for(cb_buf *out, const char *redirect_uri) { return csp_for(out, redirect_uri, false); }
bool cb_page_csp_client_for(cb_buf *out, const char *redirect_uri) { return csp_for(out, redirect_uri, true); }

static void send_with(cb_http_res *res, int status, const cb_buf *html, const char *csp) {
    cb_res_send(res, status, "text/html; charset=utf-8", html->p, html->len);
    cb_res_header(res, "Cache-Control", "no-store");
    cb_res_header(res, "Pragma", "no-cache");
    cb_res_header(res, "Content-Security-Policy", csp);
    cb_res_header(res, "X-Frame-Options", "DENY");
    cb_res_header(res, "Referrer-Policy", "no-referrer");
    cb_res_header(res, "X-Content-Type-Options", "nosniff");
}

void cb_page_send(cb_http_res *res, int status, const cb_buf *html) { send_with(res, status, html, CB_PAGE_CSP); }

static void send_to(cb_http_res *res, int status, const cb_buf *html, const char *redirect_uri, bool client) {
    cb_buf csp;
    cb_buf_init(&csp);
    csp_for(&csp, redirect_uri, client);
    send_with(res, status, html, csp.oom ? CB_PAGE_CSP : cb_buf_cstr(&csp));
    cb_buf_free(&csp);
}

void cb_page_send_to(cb_http_res *res, int status, const cb_buf *html, const char *redirect_uri) {
    send_to(res, status, html, redirect_uri, false);
}

void cb_page_send_client_to(cb_http_res *res, int status, const cb_buf *html, const char *redirect_uri) {
    send_to(res, status, html, redirect_uri, true);
}
