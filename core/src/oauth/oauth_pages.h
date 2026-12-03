// oauth_pages.h - the pages of the authorization endpoint: the login page, the consent page and the error
// page (docs/history/OAUTH_PLAN.md section 6).
//
// ONE ESCAPE. Every dynamic value (a client's name, a redirect host, a hidden field's value, a person's name,
// an error sentence) goes through cb_page_escape, the only place text enters the markup; the markup itself is
// fixed text in oauth_pages.c. A page holds no inline script, no external resource and no image: one inline <style>,
// which the Content-Security-Policy below allows and nothing else.
//
// PASSKEYS (CBASE_OAUTH_PASSKEYS=1, docs/OAUTH.md "Passkeys"). A view whose passkey_script is set adds a passkey form
// (the login page's "Sign in with a passkey", the consent page's "Add a passkey for next time" when offered) and the
// one script, <script src> from this server, which reads the form's data- attributes; such a page is sent with
// CB_PAGE_CSP_PASSKEY, which allows exactly that script. A view without it is the page as it was, byte for byte, with
// CB_PAGE_CSP. A passkey form is hidden until the script shows it, so a browser without scripts sees the password form
// alone.
//
// The forms post to the authorization endpoint's absolute URL (cb_page_view authorize_url, the issuer and /authorize,
// oauth.h cb_oauth_endpoint_url), so they stay inside the issuer's path when the app is served behind a prefix. The login page's two buttons carry the step (name=step, "login" first so the
// Enter key signs in; "signup" second, only when offered); the consent page carries step=consent as a hidden
// field and its two buttons carry the decision. Every hidden field is untrusted when it comes back (the
// endpoint validates all of it again), and the csrf field is a signed token (oauth.h cb_oauth_form_token).
#ifndef CB_OAUTH_PAGES_H
#define CB_OAUTH_PAGES_H

#include "net/http.h"
#include "util/str.h"

#include <stdbool.h>

// The Content-Security-Policy every page carries, exactly.
#define CB_PAGE_CSP "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
// The same with script-src 'self': a page that carries the passkey script.
#define CB_PAGE_CSP_PASSKEY "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; form-action 'self'; " \
                            "frame-ancestors 'none'; base-uri 'none'"

// `s` appended to b with & < > " ' written as character references (NULL is empty).
void cb_page_escape(cb_buf *b, const char *s);

// What a page shows and carries. Every pointer may be NULL (read as "").
typedef struct {
    // The authorization request as validated, each a hidden field of the forms.
    const char *client_id, *redirect_uri, *code_challenge, *resource, *scope, *state;
    const char *authorize_url;   // the forms' action: the authorization endpoint's absolute URL
    const char *csrf;            // the signed token of the page's kind
    const char *client_name;     // "" or NULL: the page says "An application"
    const char *redirect_host;   // the consent page's: where the browser is sent back to
    bool        localhost;       // that host is this computer (a loopback address)
    const char *username;        // the consent page: the signed-in name
    const char *user_id;         // the consent page: the account the csrf is bound to (a hidden field)
    const char *error;           // a visible error line, or NULL (the consent page has one only for a passkey not added)
    bool        offer_signup;    // the login page: the "Create account" button
    // Passkeys: NULL passkey_script is none of them, and the page is the page without them.
    const char *passkey_script;      // the script's URL (oauth.h CB_OAUTH_EP_PASSKEY_JS)
    const char *passkey_challenge;   // base64url of the challenge issued for this page's ceremony
    const char *passkey_rp_id;       // the RP ID (oauth.h cb_oauth_passkey_rp)
    const char *passkey_algs;        // the COSE algorithms accepted, space-separated ("-7 -8")
    const char *passkey_user_handle; // the consent page: base64url of the account's user handle
    bool        offer_passkey_add;   // the consent page: "Add a passkey for next time"
} cb_page_view;

// Each page, as HTML into out.
void cb_page_login(cb_buf *out, const cb_page_view *v);
void cb_page_consent(cb_buf *out, const cb_page_view *v);
// A page for a request that cannot be answered by a redirect: a heading and one sentence.
void cb_page_error(cb_buf *out, const char *heading, const char *text);

// Sends `html` as the answer with `status`, and every header a page carries (exactly): Cache-Control no-store,
// Pragma no-cache, Content-Type text/html; charset=utf-8, the Content-Security-Policy, X-Frame-Options DENY,
// Referrer-Policy no-referrer, X-Content-Type-Options nosniff.
void cb_page_send(cb_http_res *res, int status, const cb_buf *html);
// The same for a page that carries the passkey script: CB_PAGE_CSP_PASSKEY in place of CB_PAGE_CSP.
void cb_page_send_passkey(cb_http_res *res, int status, const cb_buf *html);

#endif
