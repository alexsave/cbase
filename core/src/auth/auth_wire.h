// auth_wire.h - the server's half of the platform's session bytes (cbase/auth_wire.h): it reads the
// request bodies of /v1/auth/* and writes the session answer. A body is read whole: a byte short, a
// byte over, a string past its field or a kind this route does not read is malformed.
#ifndef CB_AUTH_WIRE_H
#define CB_AUTH_WIRE_H

#include "cbase/auth_wire.h"

#include <stddef.h>
#include <stdint.h>

// One request body. The fields of the kind it is are set; the rest read empty. Lengths in bytes; the
// strings are not NUL-terminated.
typedef struct {
    uint8_t kind;    // CBW_SIGNUP .. CBW_PASSWORD, CBW_RECOVER, CBW_NEW_CODES
    uint8_t scope;   // CBW_SIGNOUT: CBW_SCOPE_*
    uint8_t name_len;         char name[CBW_NAME_MAX];
    uint8_t password_len;     char password[CBW_PASSWORD_MAX];       // SIGNUP, SIGNIN; PASSWORD: the current one
    uint8_t new_password_len; char new_password[CBW_PASSWORD_MAX];   // PASSWORD
    uint8_t refresh_len;      char refresh[CBW_REFRESH_MAX];         // REFRESH
    uint8_t invite_len;       char invite[CBW_INVITE_MAX];           // SIGNUP read as CB_AW_SIGNUP_INVITE: "" for none
    uint8_t how;                                                     // RECOVER: CBW_RECOVER_*
    uint8_t secret_len;       char secret[CBW_PASSWORD_MAX];         // RECOVER: the code or the one-time password
} cb_aw_request;

// Reads a body of exactly `kind`. 0, or -1 (and *out zeroed). CB_AW_SIGNUP_INVITE (never on the wire) reads a
// CBW_SIGNUP body that may end in an invite (cbase/auth_wire.h), for a server with invites on; out->kind is then
// CBW_SIGNUP. With invites off a sign-up is read as CBW_SIGNUP, exactly as before: a byte past it is malformed.
#define CB_AW_SIGNUP_INVITE 0xf1
int cb_aw_request_decode(const uint8_t *p, size_t len, uint8_t kind, cb_aw_request *out);

// A CBW_OIDC body (cbase/auth_wire.h). Lengths in bytes; the strings are not NUL-terminated.
typedef struct {
    uint8_t  idp;     // CBW_IDP_*, as sent (the route decides whether it is one)
    uint8_t  flags;   // CBW_OIDC_*; a bit this file does not know is malformed
    uint16_t token_len;  char token[CBW_ID_TOKEN_MAX];
    uint8_t  nonce_len;  char nonce[CBW_NONCE_MAX];
    uint16_t code_len;   char code[CBW_CODE_MAX];
    uint8_t  name_len;   char name[CBW_NAME_MAX];
} cb_aw_oidc;
// 0, or -1 (and *out zeroed).
int cb_aw_oidc_decode(const uint8_t *p, size_t len, cb_aw_oidc *out);

// The CBW_SESSION answer into out: its length, or -1 for a field past its bound (an access token
// over CBW_ACCESS_MAX, a refresh token over CBW_REFRESH_MAX, a user id over CBW_ID_MAX, a name over
// CBW_NAME_MAX, an expiry past u48) or an out shorter than the answer.
#define CB_AW_SESSION_MAX (2 + 2 + CBW_ACCESS_MAX + 1 + CBW_REFRESH_MAX + 6 + 1 + CBW_ID_MAX + 1 + CBW_NAME_MAX)
int cb_aw_session_encode(const char *access, size_t access_len, const char *refresh, size_t refresh_len,
                         uint64_t expires_at_ms, const char *user_id, size_t user_id_len, const char *name,
                         size_t name_len, uint8_t *out, size_t cap);
// The same answer as CBW_SESSION_CODES, n codes (NUL-terminated, each at most CBW_RECOVERY_MAX bytes) after it;
// and the CBW_CODES answer. Their length, or -1 as above, or for n over CBW_CODES_MAX.
#define CB_AW_CODES_MAX (2 + 1 + CBW_CODES_MAX * (1 + CBW_RECOVERY_MAX))
int cb_aw_session_codes_encode(const char *access, size_t access_len, const char *refresh, size_t refresh_len,
                               uint64_t expires_at_ms, const char *user_id, size_t user_id_len, const char *name,
                               size_t name_len, const char *const *codes, int n, uint8_t *out, size_t cap);
int cb_aw_codes_encode(const char *const *codes, int n, uint8_t *out, size_t cap);

#endif
