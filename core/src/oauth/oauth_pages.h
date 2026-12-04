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
#include "oauth/redirect.h"
#include "util/str.h"

#include <stdbool.h>

// The Content-Security-Policy every page carries, exactly; a page whose form can end in the redirect to the
// client (the login page, the consent page) adds that request's redirect URI to form-action
// (cb_page_csp_for, cb_page_send_to): a browser holds form-action to the redirect after a form's POST too.
// A page that carries the passkey script has script-src 'self' as well, and nothing else changes.
#define CB_PAGE_CSP_HEAD "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"
#define CB_PAGE_CSP_SCRIPT_HEAD "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; form-action 'self'"
#define CB_PAGE_CSP_TAIL "; frame-ancestors 'none'; base-uri 'none'"
#define CB_PAGE_CSP CB_PAGE_CSP_HEAD CB_PAGE_CSP_TAIL
#define CB_PAGE_CSP_PASSKEY CB_PAGE_CSP_SCRIPT_HEAD CB_PAGE_CSP_TAIL

// The policy into out for a page whose form may end in a redirect to `redirect_uri`, which must already be
// the request's validated redirect URI: form-action 'self' and that URI as a CSP source (RFC 8252's
// loopback port changes per request, so the exact URI, never a wildcard): its scheme, host, port and path,
// the query left out (CSP matches none), every byte that is not an RFC 3986 path character
// percent-encoded, and ';' and ',' (CSP's separators) with them. `script`: the page carries the passkey
// script, so the policy is CB_PAGE_CSP_PASSKEY's with the source, else CB_PAGE_CSP's. false, and that policy
// without a source, when the URI does not parse as a redirect URI (oauth/redirect.h): nothing unparsed
// reaches the header.
bool cb_page_csp_for(cb_buf *out, const char *redirect_uri, bool script);
// The CSP source for an already parsed redirect URI, appended to src: true when written, false (src untouched)
// when r is not an http or https URI with a plain host and a port of 1..65535 or none. cb_page_csp_for's one
// step after the parse, apart so a test can hand it parts the parse would never give.
bool cb_page_csp_source(cb_buf *src, const cb_redirect *r);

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
// cb_page_send with the policy of cb_page_csp_for(redirect_uri, script): for a page whose form can end in the
// redirect to the client, with or without the passkey script.
void cb_page_send_to(cb_http_res *res, int status, const cb_buf *html, const char *redirect_uri, bool script);

#endif
