#include "form.h"

#include "util/err.h"
#include "util/str.h"

#include <openssl/crypto.h>
#include <stddef.h>
#include <string.h>

int cb_form_each(const char *body, size_t n, cb_form_fn fn, void *ud) {
    char key[CB_FORM_KEY_MAX + 1], val[CB_FORM_VAL_MAX + 1];
    int rc = CB_OK, pairs = 0;
    size_t i = 0;
    while (rc == CB_OK && i < n) {
        const char *seg = body + i;
        const char *amp = memchr(seg, '&', n - i);
        size_t sn = amp ? (size_t)(amp - seg) : n - i;
        i += sn + (amp ? 1 : 0);
        if (sn == 0) continue;   // an empty piece is no pair
        const char *eq = memchr(seg, '=', sn);
        size_t kn = eq ? (size_t)(eq - seg) : sn;
        size_t vn = eq ? sn - kn - 1 : 0;
        int kl = kn ? cb_url_decode(seg, kn, key, sizeof key, true) : -1;
        int vl = vn ? cb_url_decode(eq + 1, vn, val, sizeof val, true) : 0;
        if (!vn) val[0] = 0;
        // A decoded NUL would end the text early: the length cb_url_decode says is the one strlen finds.
        if (kl < 0 || vl < 0 || (size_t)kl != strlen(key) || (size_t)vl != strlen(val) || ++pairs >= CB_FORM_PAIRS_LIMIT) {
            rc = CB_E_INVALID;
            break;
        }
        rc = fn(key, val, (size_t)vl, ud);
    }
    OPENSSL_cleanse(key, sizeof key);
    OPENSSL_cleanse(val, sizeof val);
    return rc;
}

// ---- the OAuth parameters -------------------------------------------------------------------------

static const struct {
    const char *name;
    size_t      off, cap;
} FIELDS[CB_OP_COUNT] = {
#define F(id, name, field) [id] = { name, offsetof(cb_oauth_params, field), sizeof ((cb_oauth_params *)0)->field }
    F(CB_OP_RESPONSE_TYPE, "response_type", response_type),
    F(CB_OP_CLIENT_ID, "client_id", client_id),
    F(CB_OP_REDIRECT_URI, "redirect_uri", redirect_uri),
    F(CB_OP_CODE_CHALLENGE, "code_challenge", code_challenge),
    F(CB_OP_CODE_CHALLENGE_METHOD, "code_challenge_method", code_challenge_method),
    F(CB_OP_STATE, "state", state),
    F(CB_OP_SCOPE, "scope", scope),
    F(CB_OP_RESOURCE, "resource", resource),
    F(CB_OP_GRANT_TYPE, "grant_type", grant_type),
    F(CB_OP_CODE, "code", code),
    F(CB_OP_CODE_VERIFIER, "code_verifier", code_verifier),
    F(CB_OP_REFRESH_TOKEN, "refresh_token", refresh_token),
    F(CB_OP_CLIENT_SECRET, "client_secret", client_secret),
    F(CB_OP_TOKEN, "token", token),
    F(CB_OP_TOKEN_TYPE_HINT, "token_type_hint", token_type_hint),
    F(CB_OP_USERNAME, "username", username),
    F(CB_OP_PASSWORD, "password", password),
    F(CB_OP_CSRF, "csrf", csrf),
    F(CB_OP_STEP, "step", step),
    F(CB_OP_DECISION, "decision", decision),
    F(CB_OP_NONCE_TOKEN, "nonce_token", nonce_token),
    F(CB_OP_USER, "user", user),
    F(CB_OP_INVITE, "invite", invite),
    F(CB_OP_RECOVERY_CODE, "recovery_code", recovery_code),
    F(CB_OP_NEW_PASSWORD, "new_password", new_password),
    F(CB_OP_NEW_PASSWORD2, "new_password2", new_password2),
#undef F
};

_Static_assert(CB_OP_COUNT <= 32, "cb_oauth_params present: one bit per key");

static int take_param(const char *key, const char *val, size_t vlen, void *ud) {
    cb_oauth_params *p = ud;
    for (int i = 0; i < CB_OP_COUNT; i++) {
        if (strcmp(key, FIELDS[i].name) != 0) continue;
        if (p->present & (1u << i)) return CB_E_INVALID;   // given twice
        if (vlen >= FIELDS[i].cap) return CB_E_INVALID;    // does not fit
        memcpy((char *)p + FIELDS[i].off, val, vlen + 1);
        p->present |= 1u << i;
        return CB_OK;
    }
    return CB_OK;   // a key nobody reads
}

int cb_oauth_params_parse(const char *s, size_t n, cb_oauth_params *out) {
    memset(out, 0, sizeof *out);
    int rc = cb_form_each(s, n, take_param, out);
    if (rc != CB_OK) {
        cb_oauth_params_clear(out);
        return rc;
    }
    return CB_OK;
}

bool cb_oauth_params_has(const cb_oauth_params *p, cb_oauth_param which) {
    return which >= 0 && which < CB_OP_COUNT && (p->present & (1u << which)) != 0;
}

const char *cb_oauth_params_get(const cb_oauth_params *p, cb_oauth_param which) {
    return which >= 0 && which < CB_OP_COUNT ? (const char *)p + FIELDS[which].off : NULL;
}

size_t cb_oauth_param_cap(cb_oauth_param which) { return which >= 0 && which < CB_OP_COUNT ? FIELDS[which].cap : 0; }

const char *cb_oauth_param_name(cb_oauth_param which) { return which >= 0 && which < CB_OP_COUNT ? FIELDS[which].name : NULL; }

void cb_oauth_params_clear(cb_oauth_params *p) { OPENSSL_cleanse(p, sizeof *p); }
