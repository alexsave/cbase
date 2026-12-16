// form.h - the strict reader of application/x-www-form-urlencoded text, for the OAuth endpoints'
// query strings (GET /authorize) and POST bodies (/token, /revoke, /authorize's login and consent
// steps), and the OAuth parameters taken from it (docs/history/OAUTH_PLAN.md section 6).
//
// Strict means every doubt is a refusal, never a repair:
//   - a percent escape that is not '%' and two hex digits, or one cut short by the end;
//   - a decoded NUL byte (a "%00" or a raw NUL in the text) in a key or a value;
//   - a key of more than CB_FORM_KEY_MAX bytes or a value of more than CB_FORM_VAL_MAX, decoded;
//   - an empty key ("=x");
//   - CB_FORM_PAIRS_LIMIT pairs or more.
// '+' is a space. A pair without '=' is a key with an empty value ("a&b=1"), and an empty piece
// between '&' (or at either end) is no pair, as in the WHATWG URL standard. The decoded bytes are
// not checked for UTF-8: a password is whatever bytes the person typed.
// Pure over buffers: no socket, no store, no clock, no randomness.
#ifndef CB_OAUTH_FORM_H
#define CB_OAUTH_FORM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CB_FORM_KEY_MAX     64     // decoded bytes of a key
#define CB_FORM_VAL_MAX     2048   // decoded bytes of a value
#define CB_FORM_PAIRS_LIMIT 64     // a text of this many pairs or more is refused

// Called once per pair, in order, with the decoded key and value (both NUL-terminated, the value
// vlen bytes long; both live on the reader's stack and are wiped when it returns). Answers CB_OK to
// go on, or any other code to stop: cb_form_each returns it.
typedef int (*cb_form_fn)(const char *key, const char *val, size_t vlen, void *ud);

// Reads the n bytes at body (not NUL-terminated in general; NULL with n 0 is empty). CB_OK when every
// pair was handed on, CB_E_INVALID for any refusal above, or what fn answered to stop. fn has been
// called for the pairs before a refusal: a caller that needs all-or-nothing clears what it filled.
int cb_form_each(const char *body, size_t n, cb_form_fn fn, void *ud);

// ---- the OAuth parameters -------------------------------------------------------------------------

// The keys the endpoints read, in the order of cb_oauth_params's fields.
typedef enum {
    CB_OP_RESPONSE_TYPE, CB_OP_CLIENT_ID, CB_OP_REDIRECT_URI, CB_OP_CODE_CHALLENGE, CB_OP_CODE_CHALLENGE_METHOD,
    CB_OP_STATE, CB_OP_SCOPE, CB_OP_RESOURCE, CB_OP_GRANT_TYPE, CB_OP_CODE, CB_OP_CODE_VERIFIER,
    CB_OP_REFRESH_TOKEN, CB_OP_CLIENT_SECRET, CB_OP_TOKEN, CB_OP_TOKEN_TYPE_HINT, CB_OP_USERNAME,
    CB_OP_PASSWORD, CB_OP_CSRF, CB_OP_STEP, CB_OP_DECISION, CB_OP_NONCE_TOKEN, CB_OP_USER,
    CB_OP_INVITE, CB_OP_RECOVERY_CODE, CB_OP_NEW_PASSWORD, CB_OP_NEW_PASSWORD2,
    CB_OP_COUNT
} cb_oauth_param;

// Each field holds the decoded value (NUL-terminated, "" when absent) of the key of the same name;
// its array size is its cap, one byte more than the longest value taken. A longer value is a
// refusal, never a cut.
typedef struct {
    char response_type[16];
    char client_id[128];
    char redirect_uri[256];
    char code_challenge[128];
    char code_challenge_method[16];
    char state[512];
    char scope[256];
    char resource[256];
    char grant_type[32];
    char code[128];
    char code_verifier[129];
    char refresh_token[256];
    char client_secret[256];
    char token[1024];
    char token_type_hint[32];
    char username[256];
    char password[512];
    char csrf[256];
    char step[16];
    char decision[16];
    char nonce_token[512];
    char user[48];      // the consent form's account id (a UUID: 36 characters)
    // The login page's sign-up and recovery forms (docs/OAUTH.md "Invites, the account cap, recovery codes and the
    // operator's reset"): the invite and the recovery code as typed, and a new password twice.
    char invite[72];
    char recovery_code[72];
    char new_password[512];
    char new_password2[512];
    uint32_t present;   // bit (1 << CB_OP_x) set for each key that appeared, even with an empty value
} cb_oauth_params;

// Reads the n bytes at s (a query string without its '?', or a POST body) into *out. Keys not in
// cb_oauth_param are ignored. CB_OK, or CB_E_INVALID, with *out wiped, for: anything cb_form_each
// refuses, a known key given twice (RFC 6749 section 3.1: a parameter MUST NOT be included more than
// once), or a value that does not fit its field.
int cb_oauth_params_parse(const char *s, size_t n, cb_oauth_params *out);

// Did the key appear (its value may be empty)?
bool cb_oauth_params_has(const cb_oauth_params *p, cb_oauth_param which);

// The field's text and its capacity in bytes (with the NUL), NULL and 0 for a value out of range.
const char *cb_oauth_params_get(const cb_oauth_params *p, cb_oauth_param which);
size_t      cb_oauth_param_cap(cb_oauth_param which);
const char *cb_oauth_param_name(cb_oauth_param which);

// Wipes the whole struct with OPENSSL_cleanse (it may hold a password, a secret, a verifier). The
// compiler may not drop it, as it may a memset.
void cb_oauth_params_clear(cb_oauth_params *p);

#endif
