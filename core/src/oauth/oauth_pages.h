// oauth_pages.h - the pages of the authorization endpoint: the login page, the consent page and the error
// page (docs/history/OAUTH_PLAN.md section 6).
//
// ONE ESCAPE. Every dynamic value (a client's name, a redirect host, a hidden field's value, a person's name,
// an error sentence) goes through cb_page_escape, the only place text enters the markup; the markup itself is
// fixed text in oauth_pages.c. A page holds no external resource and no image: one inline <style>, which the
// Content-Security-Policy below allows, and, on a page that offers a passkey, the two inline scripts of the browser client.
//
// PASSKEYS (CBASE_OAUTH_PASSKEYS=1, docs/OAUTH.md "Passkeys"). A view whose passkeys is set adds a passkey form (the
// login page's "Sign in with a passkey", the consent page's "Add a passkey for next time" when offered) whose data-
// attributes carry what the browser's ceremony needs. A view without it is the page as it was, byte for byte. A
// passkey form is hidden until the browser client shows it, and the page that carries the form carries the client:
// two inline scripts (the string table, then the shim and the module bundled into it, one file of the tree,
// cbase_oauth_client_html, which client/hosts/*/oauth_login builds) just before </body>. The policy of such a page
// (cb_page_csp_client_for) names each script by the SHA-256 of its text, worked out from that same file.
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
#define CB_PAGE_CSP_BASE "default-src 'none'; style-src 'unsafe-inline'"
#define CB_PAGE_CSP_FORM "; form-action 'self'"
#define CB_PAGE_CSP_HEAD CB_PAGE_CSP_BASE CB_PAGE_CSP_FORM
#define CB_PAGE_CSP_TAIL "; frame-ancestors 'none'; base-uri 'none'"
#define CB_PAGE_CSP CB_PAGE_CSP_HEAD CB_PAGE_CSP_TAIL
// What a page that carries the browser client adds between style-src and form-action: its scripts by hash (cb_page_csp_client_for
// writes "script-src 'sha256-...' 'sha256-...' 'wasm-unsafe-eval'"), the module's own compile ('wasm-unsafe-eval': the policy's
// word for compiling WebAssembly, which says nothing of eval of text) and its fetch (the module is a data: URL, so connect-src
// is data: and nothing else). Never 'unsafe-inline' for a script, never 'self': no script is served from anywhere.
#define CB_PAGE_CSP_CLIENT_TAIL " 'wasm-unsafe-eval'; connect-src data:"

// The policy into out for a page whose form may end in a redirect to `redirect_uri`, which must already be
// the request's validated redirect URI: form-action 'self' and that URI as a CSP source (RFC 8252's
// loopback port changes per request, so the exact URI, never a wildcard): its scheme, host, port and path,
// the query left out (CSP matches none), every byte that is not an RFC 3986 path character
// percent-encoded, and ';' and ',' (CSP's separators) with them. false, and CB_PAGE_CSP alone, when the
// URI does not parse as a redirect URI (oauth/redirect.h): nothing unparsed reaches the header.
bool cb_page_csp_for(cb_buf *out, const char *redirect_uri);
// cb_page_csp_for for a page that carries the browser client: the same, with script-src (one 'sha256-...' for each inline
// script of the client, in page order), 'wasm-unsafe-eval' and connect-src data: between style-src and form-action:
//   default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-A' 'sha256-B' 'wasm-unsafe-eval'; connect-src data:;
//   form-action 'self' <redirect>; frame-ancestors 'none'; base-uri 'none'
// false when the redirect URI does not parse (as cb_page_csp_for) or the client holds no script: the policy written is
// then CB_PAGE_CSP alone, so a page that could not name its scripts runs none.
bool cb_page_csp_client_for(cb_buf *out, const char *redirect_uri);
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
    // Passkeys: false is none of them, and the page is the page without them.
    bool        passkeys;            // the page offers a passkey form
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
// cb_page_send with the policy of cb_page_csp_for(redirect_uri): for a page whose form can end in the
// redirect to the client.
void cb_page_send_to(cb_http_res *res, int status, const cb_buf *html, const char *redirect_uri);
// cb_page_send_to for a page that carries the browser client (a view with passkeys that shows the passkey form): the policy
// of cb_page_csp_client_for.
void cb_page_send_client_to(cb_http_res *res, int status, const cb_buf *html, const char *redirect_uri);

#endif
