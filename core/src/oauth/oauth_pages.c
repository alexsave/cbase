// oauth_pages.c - the authorization endpoint's pages (oauth_pages.h).
#include "oauth/oauth_pages.h"

#include "b64/b64.h"
#include "oauth/oauth.h"
#include "util/err.h"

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

// ---- the look ---------------------------------------------------------------------------------

// One stylesheet for every page, in variables: one centered column, label and text rows between rules, controls of one
// height (48 px on a phone, with 16 px text in a field, so a phone does not zoom into it). [hidden] wins over every display,
// because a passkey form is hidden until the browser's client shows it.
static const char STYLE[] =
    "*{box-sizing:border-box}[hidden]{display:none!important}"
    "html{background:var(--bg);-webkit-text-size-adjust:100%;text-size-adjust:100%}"
    "body{margin:0;min-height:100vh;min-height:100dvh;display:flex;align-items:center;justify-content:center;padding:32px 16px;"
    "background:var(--bg);color:var(--text);font:var(--fs)/1.55 var(--ff);-webkit-font-smoothing:antialiased}"
    "main{width:100%;max-width:400px;display:flex;flex-direction:column;gap:20px}main.sign{max-width:320px}"
    "main.note{text-align:center;text-wrap:balance}"
    "h1{margin:0;font-size:1.385em;line-height:1.4;font-weight:600}p{margin:0}"
    "h1.off{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}"
    "strong{font-weight:600}bdi,.host{overflow-wrap:anywhere}"
    ".mark{align-self:center;display:block;height:64px;width:auto;max-width:100%;object-fit:contain;margin-bottom:4px}"
    ".sign .mark{height:110px;margin-bottom:8px}"
    ".product{text-align:center;font-weight:600}"
    "dl{margin:0;border-bottom:1px solid var(--line)}"
    "dl div{display:grid;grid-template-columns:9ch minmax(0,1fr);gap:12px;padding:9px 0;border-top:1px solid var(--line)}"
    "dt,label,.muted{color:var(--muted)}dd{margin:0}.muted{display:block}"
    ".forms,form{display:flex;flex-direction:column;gap:12px;margin:0}.forms{gap:20px}.sign .forms{gap:12px}"
    "label{display:block}"
    "input{display:block;width:100%;height:calc(var(--fs) + 23px);margin:4px 0 0;padding:0 10px;font:inherit;color:var(--text);"
    "background:var(--field);border:1px solid var(--edge);border-radius:var(--r)}"
    "input:focus{outline:none;border-color:var(--button)}"
    "button{display:block;width:100%;height:calc(var(--fs) + 23px);margin:0;padding:0 12px;font:inherit;color:var(--on-button);"
    "background:var(--button);border:1px solid var(--button);border-radius:var(--r);cursor:pointer}"
    "button.secondary{color:var(--text);background:var(--bg);border-color:var(--edge)}"
    "button.deny{color:var(--text);background:var(--bg);border-color:var(--muted)}"
    "button:focus-visible{outline:2px solid var(--button);outline-offset:2px}"
    ".error{color:var(--error)}"
    ".pair{display:grid;grid-template-columns:1fr 1fr;gap:10px}"
    "@media (max-width:699px){input{height:48px;font-size:16px}button{height:48px}}";

// The colors of a product that gives none: light and dark by the person's setting.
static const char NEUTRAL[] =
    ":root{color-scheme:light dark;--bg:#fff;--field:#f5f6f8;--text:#1a1d23;--muted:#555e6b;--line:#dde1e7;--edge:#b9c0ca;"
    "--button:#1a1d23;--on-button:#fff;--error:#b3261e}"
    "@media (prefers-color-scheme:dark){:root{--bg:#121417;--field:#1b1e23;--text:#e8ebef;--muted:#a0a8b3;--line:#2a2f36;"
    "--edge:#49505a;--button:#e8ebef;--on-button:#121417;--error:#ff9a91}}";
#define NEUTRAL_FONT "system-ui,-apple-system,\"Segoe UI\",Roboto,sans-serif"

#define LOOK_DOES_MAX  8
#define LOOK_LABEL_MAX 9   // the rows' first column, in characters (STYLE's 9ch)

static bool color_ok(const char *c) {
    if (!c || strlen(c) != 7 || c[0] != '#') return false;
    for (int i = 1; i < 7; i++)
        if (!isxdigit((unsigned char)c[i])) return false;
    return true;
}

// Only these bytes of a font list reach the stylesheet, so it cannot end the declaration or the element.
static bool font_ok(const char *f) {
    for (; *f; f++)
        if (!isalnum((unsigned char)*f) && !strchr(" ,-_\"", *f)) return false;
    return true;
}

static bool mark_ok(const char *m) {
    if (m[0] != '/' || m[1] == '/') return false;   // "//host/x" names another host
    for (; *m; m++)
        if (!isalnum((unsigned char)*m) && !strchr("-._~/", *m)) return false;
    return true;
}

int cb_oauth_look_check(const cb_app *app, char *err, size_t cap) {
    const cb_oauth_look *l = app ? app->oauth_look : NULL;
    if (!l) return CB_OK;
    const char *bad = NULL;
    if (!l->name || !l->name[0]) bad = "has no name";
    else if (l->mark && (!mark_ok(l->mark) || l->mark_w < 1 || l->mark_h < 1 || l->mark_w > 10000 || l->mark_h > 10000))
        bad = "has a mark that is not a path of this server (\"/brand/mark.svg\") with its mark_w and mark_h";
    else if (l->n_does < 0 || l->n_does > LOOK_DOES_MAX || (l->n_does > 0) != (l->does != NULL))
        bad = "has does and n_does that do not agree, or more than 8 rows";
    else if (l->font && !font_ok(l->font)) bad = "has a font that is not a plain list of font names";
    else if (l->font_px != 0 && (l->font_px < 11 || l->font_px > 20)) bad = "has a font_px outside 11 to 20";
    else if (l->radius_px < 0 || l->radius_px > 20) bad = "has a radius_px outside 0 to 20";
    for (int i = 0; !bad && i < l->n_does; i++)
        if (!l->does[i].label || !l->does[i].label[0] || strlen(l->does[i].label) > LOOK_LABEL_MAX || !l->does[i].text || !l->does[i].text[0])
            bad = "has a row without a label of 1 to 9 characters or without its text";
    if (!bad && l->colors) {
        const cb_oauth_look_colors *c = l->colors;
        const char *const all[] = { c->bg, c->field, c->text, c->muted, c->line, c->edge, c->button, c->on_button, c->error };
        for (size_t i = 0; !bad && i < sizeof all / sizeof all[0]; i++)
            if (!color_ok(all[i])) bad = "has a color that is not \"#rrggbb\" (all nine are given, or colors is NULL)";
    }
    if (!bad) return CB_OK;
    snprintf(err, cap, "the app %s's oauth_look %s", app->name ? app->name : "", bad);
    return CB_E_INVALID;
}

// :root's variables for this look. Every value passed cb_oauth_look_check at boot, so none can leave its declaration.
static void look_vars(cb_buf *b, const cb_oauth_look *l) {
    const cb_oauth_look_colors *c = l ? l->colors : NULL;
    if (c)
        cb_buf_printf(b, ":root{color-scheme:%s;--bg:%s;--field:%s;--text:%s;--muted:%s;--line:%s;--edge:%s;--button:%s;--on-button:%s;"
                         "--error:%s}", c->dark ? "dark" : "light", c->bg, c->field, c->text, c->muted, c->line, c->edge, c->button,
                      c->on_button, c->error);
    else cb_buf_puts(b, NEUTRAL);
    cb_buf_printf(b, ":root{--ff:%s;--fs:%dpx;--r:%dpx}", l && l->font ? l->font : NEUTRAL_FONT, l && l->font_px ? l->font_px : 16,
                  l ? l->radius_px : 6);
}

// ---- the shared parts -----------------------------------------------------------------------

// The page up to its content: the title ("Sign in - openloops"), the style, <main> and the mark.
static void head(cb_buf *b, const cb_page_face *f, const char *title, const char *cls) {
    const cb_oauth_look *l = f->look;
    const char *scheme = !l || !l->colors ? "light dark" : l->colors->dark ? "dark" : "light";
    cb_buf_puts(b, "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
                   "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
                   "<meta name=\"color-scheme\" content=\"");
    cb_buf_puts(b, scheme);
    cb_buf_puts(b, "\"><meta name=\"robots\" content=\"noindex\"><title>");
    cb_page_escape(b, title);
    if (l) {
        cb_buf_puts(b, " - ");
        cb_page_escape(b, l->name);
    }
    cb_buf_puts(b, "</title><style>");
    look_vars(b, l);
    cb_buf_puts(b, STYLE);
    cb_buf_puts(b, "</style></head><body><main class=\"");
    cb_buf_puts(b, cls);
    cb_buf_puts(b, "\">\n");
    if (l && l->mark) {
        cb_buf_puts(b, "<img class=\"mark\" src=\"");
        cb_page_escape(b, f->base_url);
        cb_page_escape(b, l->mark);
        cb_buf_printf(b, "\" width=\"%d\" height=\"%d\" alt=\"", l->mark_w, l->mark_h);
        cb_page_escape(b, l->name);
        cb_buf_puts(b, "\">\n");
    } else if (l) {
        cb_buf_puts(b, "<p class=\"product\">");
        cb_page_escape(b, l->name);
        cb_buf_puts(b, "</p>\n");
    }
}

static void tail(cb_buf *b) { cb_buf_puts(b, "</main></body></html>\n"); }

// What the application asks to use: "your openloops", or "your account".
static void your_product(cb_buf *b, const cb_page_face *f) {
    cb_buf_puts(b, "your ");
    if (f->look) cb_page_escape(b, f->look->name);
    else cb_buf_puts(b, "account");
}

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

// Text from outside (the name an application registered for itself, the host it goes back to), escaped. <bdi> keeps its
// writing direction to itself, so a right-to-left character in a name cannot reorder the words around it.
static void claim(cb_buf *b, const char *s) {
    cb_buf_puts(b, "<strong><bdi>");
    cb_page_escape(b, s);
    cb_buf_puts(b, "</bdi></strong>");
}

static void host(cb_buf *b, const cb_page_view *v) {
    cb_buf_puts(b, "<strong class=\"host\">");
    cb_page_escape(b, v->redirect_host);
    cb_buf_puts(b, "</strong>");
}

static bool named(const cb_page_view *v) { return v->client_name && v->client_name[0]; }

// The page's error line, when it has one (the login page's refusals; the consent page's passkey that was not added).
static void error_line(cb_buf *b, const cb_page_view *v) {
    if (!v->error || !v->error[0]) return;
    cb_buf_puts(b, "<p class=\"error\" role=\"alert\">");
    cb_page_escape(b, v->error);
    cb_buf_puts(b, "</p>\n");
}

// ---- the login page -------------------------------------------------------------------------

// "Use a recovery code": a form of its own (step=recover) behind a <details>, so it costs the page nothing until it is
// opened and needs no script: the name, the code and a new password twice. A recovery code signs in once and the new
// password is set in the same step, so the person is never in with a password they do not know.
static void recovery_form(cb_buf *b, const cb_page_view *v) {
    // Its own rules, here so a page without the form keeps its bytes: the open form stands off its summary.
    cb_buf_puts(b, "<style>summary{cursor:pointer}details[open]>summary{margin-bottom:12px}</style>\n");
    cb_buf_puts(b, v->recovery_open ? "<details open>" : "<details>");
    cb_buf_puts(b, "<summary>Use a recovery code</summary>\n");
    form_open(b, v);
    request_fields(b, v);
    hidden(b, "step", "recover");
    cb_buf_puts(b, "<label>Username<input name=\"username\" type=\"text\" autocomplete=\"username\" autocapitalize=\"none\" "
                   "autocorrect=\"off\" spellcheck=\"false\" required");
    if (v->recovery_open && v->login_name && v->login_name[0]) {
        cb_buf_puts(b, " value=\"");
        cb_page_escape(b, v->login_name);
        cb_buf_putc(b, '"');
    }
    cb_buf_puts(b, "></label>\n"
                   "<label>Recovery code<input name=\"recovery_code\" type=\"text\" autocomplete=\"off\" autocapitalize=\"characters\" "
                   "autocorrect=\"off\" spellcheck=\"false\" required");
    // The form came back with its refusal: the cursor waits at the code, not in the sign-in form above.
    cb_buf_puts(b, v->recovery_open ? " autofocus></label>\n" : "></label>\n");
    cb_buf_puts(b, "<label>New password<input name=\"new_password\" type=\"password\" autocomplete=\"new-password\" required></label>\n"
                   "<label>New password again<input name=\"new_password2\" type=\"password\" autocomplete=\"new-password\" required></label>\n");
    if (v->recovery_open) error_line(b, v);
    cb_buf_puts(b, "<button type=\"submit\" class=\"secondary\">Sign in with the code</button>\n</form>\n</details>\n");
}

void cb_page_login(cb_buf *out, const cb_page_view *v) {
    const cb_oauth_look *l = v->face.look;
    head(out, &v->face, "Sign in", "sign");
    // Under a mark the heading is for a screen reader: the mark, the sentence and the form say it to the eye.
    cb_buf_puts(out, l && l->mark ? "<h1 class=\"off\">Sign in</h1>\n<p>" : "<h1>Sign in</h1>\n<p>");
    if (named(v)) {
        cb_buf_puts(out, "An app that calls itself ");
        claim(out, v->client_name);
    } else {
        cb_buf_puts(out, "An app that gave no name");
    }
    cb_buf_puts(out, " asks to use ");
    your_product(out, &v->face);
    cb_buf_puts(out, ". It sends you back to ");
    host(out, v);
    cb_buf_puts(out, ".</p>\n<div class=\"forms\">\n");
    form_open(out, v);
    request_fields(out, v);
    // A refused sign-in gives back the name as it was typed, whatever the refusal was, and the cursor waits at the password.
    const bool typed = v->login_name && v->login_name[0];
    cb_buf_puts(out, "<label>Username<input id=\"username\" name=\"username\" type=\"text\" autocomplete=\"username\" autocapitalize=\"none\" "
                     "autocorrect=\"off\" spellcheck=\"false\" required");
    if (typed) {
        cb_buf_puts(out, " value=\"");
        cb_page_escape(out, v->login_name);
        cb_buf_putc(out, '"');
    }
    // With the recovery form open (its refusal) the cursor is there instead (recovery_form).
    const bool here = !v->recovery_open;
    cb_buf_puts(out, typed || !here ? "></label>\n" : " autofocus></label>\n");
    cb_buf_puts(out, "<label>Password<input id=\"password\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required");
    cb_buf_puts(out, typed && here ? " autofocus></label>\n" : "></label>\n");
    if (v->offer_signup && v->ask_invite)
        cb_buf_puts(out, "<label>Invite code <span class=\"muted\">Only to create an account</span>"
                         "<input id=\"invite\" name=\"invite\" type=\"text\" autocomplete=\"off\" autocapitalize=\"characters\" "
                         "autocorrect=\"off\" spellcheck=\"false\"></label>\n");
    if (!v->recovery_open) error_line(out, v);
    cb_buf_puts(out, "<button type=\"submit\" name=\"step\" value=\"login\">Sign in</button>\n");
    if (v->offer_signup)
        cb_buf_puts(out, "<button type=\"submit\" name=\"step\" value=\"signup\" class=\"secondary\">Create account</button>\n");
    cb_buf_puts(out, "</form>\n");
    if (v->offer_recovery) recovery_form(out, v);
    if (v->passkeys) {
        // A form of its own (step=passkey), so the password form's required fields never stand in its way.
        passkey_form_open(out, v, "get");
        request_fields(out, v);
        hidden(out, "step", "passkey");
        static const char *const FIELDS[] = { "passkey_id", "passkey_client_data", "passkey_auth_data", "passkey_signature",
                                              "passkey_user_handle" };
        for (size_t i = 0; i < sizeof FIELDS / sizeof FIELDS[0]; i++) hidden(out, FIELDS[i], "");
        cb_buf_puts(out, "<button type=\"submit\" class=\"secondary\">Sign in with a passkey</button>\n</form>\n</div>\n");
        tail_client(out);
        return;
    }
    cb_buf_puts(out, "</div>\n");
    tail(out);
}

// ---- the consent page -----------------------------------------------------------------------

static void row(cb_buf *b, const char *label, const char *text) {
    cb_buf_puts(b, "<div><dt>");
    cb_page_escape(b, label);
    cb_buf_puts(b, "</dt><dd>");
    cb_page_escape(b, text);
    cb_buf_puts(b, "</dd></div>\n");
}

// What each granted scope means to the person, in plain words: "mcp" is the product's own rows, or one neutral row. A scope
// this server was configured with and has no words for is shown by its name.
static void permission_rows(cb_buf *b, const cb_oauth_look *l, const char *scope) {
    for (const char *p = scope ? scope : ""; *p;) {
        while (*p == ' ') p++;
        size_t n = strcspn(p, " ");
        if (n == 0) break;
        if (n == 3 && memcmp(p, "mcp", 3) == 0) {
            for (int i = 0; l && i < l->n_does; i++) row(b, l->does[i].label, l->does[i].text);
            if (!l || l->n_does == 0) row(b, "Uses", "This service's tools, on your behalf");
        } else {
            char tok[260];
            size_t m = n < sizeof tok - 1 ? n : sizeof tok - 1;
            memcpy(tok, p, m);
            tok[m] = 0;
            row(b, "Scope", tok);
        }
        p += n;
    }
}

void cb_page_consent(cb_buf *out, const cb_page_view *v) {
    const cb_oauth_look *l = v->face.look;
    head(out, &v->face, "Allow access", "ask");
    if (l) {
        cb_buf_puts(out, "<h1>Allow this app to use ");
        your_product(out, &v->face);
        cb_buf_puts(out, "?</h1>\n");
    } else {
        cb_buf_puts(out, "<h1>Allow access?</h1>\n");
    }
    error_line(out, v);
    // The name is the application's own word, and the page says so beside it; where the browser goes is what this server knows.
    cb_buf_puts(out, "<dl>\n<div><dt>App</dt><dd>");
    if (named(v)) {
        claim(out, v->client_name);
        cb_buf_puts(out, "<span class=\"muted\">The app chose this name. ");
        if (l) cb_page_escape(out, l->name);
        else cb_buf_puts(out, "This server");
        cb_buf_puts(out, " has not checked it.</span>");
    } else {
        cb_buf_puts(out, "It gave no name");
    }
    cb_buf_puts(out, "</dd></div>\n<div><dt>Next</dt><dd>Your browser goes to ");
    host(out, v);
    cb_buf_puts(out, "</dd></div>\n");
    permission_rows(out, l, v->scope);
    row(out, "Keeps", "This access, until it is ended");
    row(out, "Account", v->username);
    cb_buf_puts(out, "</dl>\n");
    if (v->localhost)
        cb_buf_puts(out, "<p class=\"error\" role=\"note\">This app runs on your own computer. Allow it only if you started it yourself.</p>\n");
    cb_buf_puts(out, "<div class=\"forms\">\n");
    form_open(out, v);
    request_fields(out, v);
    hidden(out, "step", "consent");
    hidden(out, "user", v->user_id);
    cb_buf_puts(out, "<div class=\"pair\">"
                     "<button type=\"submit\" name=\"decision\" value=\"deny\" class=\"deny\">Deny</button>"
                     "<button type=\"submit\" name=\"decision\" value=\"allow\">Allow</button></div>\n"
                     "</form>\n");
    if (v->passkeys && v->offer_passkey_add) {
        passkey_form_open(out, v, "create");
        request_fields(out, v);
        hidden(out, "step", "passkey_add");
        hidden(out, "user", v->user_id);
        hidden(out, "passkey_client_data", "");
        hidden(out, "passkey_attestation", "");
        cb_buf_puts(out, "<button type=\"submit\" class=\"secondary\">Add a passkey for next time</button>\n</form>\n</div>\n");
        tail_client(out);
        return;
    }
    cb_buf_puts(out, "</div>\n");
    tail(out);
}

// ---- sign-up and recovery ---------------------------------------------------------------------

void cb_page_codes(cb_buf *out, const cb_page_view *v) {
    head(out, &v->face, "Save your recovery codes", "sign");
    cb_buf_puts(out, "<h1>Save your recovery codes</h1>\n"
                     "<p>Each code signs you in once if you forget your password. This is the only time they are shown: write them "
                     "down, or keep them in a password manager, away from this device.</p>\n<ol>\n");
    for (int i = 0; i < v->n_codes; i++) {
        cb_buf_puts(out, "<li><code>");
        cb_page_escape(out, v->codes[i]);
        cb_buf_puts(out, "</code></li>\n");
    }
    cb_buf_puts(out, "</ol>\n<p class=\"muted\">An account with no password, no passkey and no code left can be opened again only by "
                     "the server's operator.</p>\n<div class=\"forms\">\n");
    form_open(out, v);
    request_fields(out, v);
    hidden(out, "step", "codes_saved");
    hidden(out, "user", v->user_id);
    cb_buf_puts(out, "<button type=\"submit\">I saved these codes</button>\n</form>\n</div>\n");
    tail(out);
}

void cb_page_new_password(cb_buf *out, const cb_page_view *v) {
    head(out, &v->face, "Choose a new password", "sign");
    cb_buf_puts(out, "<h1>Choose a new password</h1>\n<p>The password of ");
    claim(out, v->username);
    cb_buf_puts(out, " was reset. Choose a new one to go on. Every other sign-in to this account has ended.</p>\n"
                     "<div class=\"forms\">\n");
    form_open(out, v);
    request_fields(out, v);
    hidden(out, "step", "reset");
    hidden(out, "user", v->user_id);
    cb_buf_puts(out, "<label>New password<input name=\"new_password\" type=\"password\" autocomplete=\"new-password\" required "
                     "autofocus></label>\n"
                     "<label>New password again<input name=\"new_password2\" type=\"password\" autocomplete=\"new-password\" "
                     "required></label>\n");
    error_line(out, v);
    cb_buf_puts(out, "<button type=\"submit\">Set the password</button>\n</form>\n</div>\n");
    tail(out);
}

// ---- a page with one thing to say ---------------------------------------------------------------

void cb_page_message(cb_buf *out, const cb_page_face *f, const char *heading, const char *text) {
    head(out, f, heading, "note");
    cb_buf_puts(out, "<h1>");
    cb_page_escape(out, heading);
    cb_buf_puts(out, "</h1>\n<p class=\"muted\">");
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
bool cb_page_csp(cb_buf *out, const char *redirect_uri, unsigned parts) {
    cb_redirect r;
    cb_buf src, scripts;
    cb_buf_init(&src);
    cb_buf_init(&scripts);
    bool ok = redirect_uri && cb_redirect_parse(redirect_uri, &r) && cb_page_csp_source(&src, &r) && !src.oom;
    // A page that carries the client names its scripts; one whose scripts cannot be named gets the policy with none.
    const bool client = (parts & CB_PAGE_CLIENT) != 0;
    if (client && ok && (client_script_sources(&scripts) == 0 || scripts.oom)) ok = false;
    cb_buf_puts(out, CB_PAGE_CSP_BASE);
    if (parts & CB_PAGE_IMAGES) cb_buf_puts(out, CB_PAGE_CSP_IMAGES);
    if (client && ok) {
        cb_buf_puts(out, "; script-src ");
        cb_buf_puts(out, cb_buf_cstr(&scripts));
        cb_buf_puts(out, CB_PAGE_CSP_CLIENT_TAIL);
    }
    cb_buf_puts(out, CB_PAGE_CSP_FORM);
    if (ok) {
        cb_buf_putc(out, ' ');
        cb_buf_puts(out, cb_buf_cstr(&src));
    }
    cb_buf_puts(out, CB_PAGE_CSP_TAIL);
    cb_buf_free(&src);
    cb_buf_free(&scripts);
    return ok;
}

void cb_page_send(cb_http_res *res, int status, const cb_buf *html, const char *redirect_uri, unsigned parts) {
    cb_buf csp;
    cb_buf_init(&csp);
    cb_page_csp(&csp, redirect_uri, parts);
    cb_res_send(res, status, "text/html; charset=utf-8", html->p, html->len);
    cb_res_header(res, "Cache-Control", "no-store");
    cb_res_header(res, "Pragma", "no-cache");
    cb_res_header(res, "Content-Security-Policy", csp.oom ? CB_PAGE_CSP : cb_buf_cstr(&csp));
    cb_res_header(res, "X-Frame-Options", "DENY");
    cb_res_header(res, "Referrer-Policy", "no-referrer");
    cb_res_header(res, "X-Content-Type-Options", "nosniff");
    cb_buf_free(&csp);
}

void cb_page_face_of(const cb_ctx *ctx, cb_page_face *f) {
    memset(f, 0, sizeof *f);
    f->look = ctx && ctx->app ? ctx->app->oauth_look : NULL;
    if (!ctx || !ctx->cfg || !cb_oauth_issuer(ctx, f->base_url, sizeof f->base_url)) f->base_url[0] = 0;
}

unsigned cb_page_face_parts(const cb_page_face *f) { return f->look && f->look->mark ? CB_PAGE_IMAGES : 0; }

void cb_page_notice(const cb_ctx *ctx, cb_http_res *res, int status, const char *heading, const char *text) {
    cb_page_face f;
    cb_page_face_of(ctx, &f);
    cb_buf b;
    cb_buf_init(&b);
    cb_page_message(&b, &f, heading, text);
    cb_page_send(res, status, &b, NULL, cb_page_face_parts(&f));
    cb_buf_free(&b);
}
