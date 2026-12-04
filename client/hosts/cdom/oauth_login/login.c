/* login.c - the browser client of the OAuth login and consent pages (docs/OAUTH.md section 4.2): it runs the
 * passkey ceremony on the page's passkey form and submits the form with the answer.
 *
 * The page is the server's (core/src/oauth/oauth_pages.c) and this client draws nothing. The passkey form
 * is `hidden` and carries data-passkey ("get" on the login page, "create" on the consent page), data-challenge,
 * data-rp-id and, for create, data-algs, data-user-id and data-user-name, all base64url where they are bytes.
 * The client unhides the form when the browser has WebAuthn, and on a click of its button (the user gesture
 * a ceremony needs) reads those attributes, calls the browser, writes the answer into the form's hidden
 * fields as base64url, and submits the form. Nothing else is sent and no JSON is made: the fields are the wire.
 *
 * Whatever goes wrong leaves the page as it was or removes the passkey form, so the password form is
 * always what a person is left with. */
#include "cdom.h"
#include "cdom_credentials.h"
#include "b64/b64.h"

#include <stdbool.h>
#include <stdint.h>

/* The server's form reader keeps a field to 2048 characters (core/src/oauth/oauth_authorize.c): a longer
 * answer is never written, and the form never submitted. */
#define FIELD_MAX 2048
/* What the page can hand us: the challenge is 32 bytes (43 characters), a user handle 16 bytes. */
#define ATTR_MAX 256
#define RAW_MAX 128
#define ALGS_MAX 8

enum { TOKEN_GET = 1, TOKEN_CREATE = 2 };

/* The passkey form, as a CD_RESULT: every use asks for it again, since any call replaces CD_RESULT. */
static bool find_form(void) {
    cd_call_args(CD_DOCUMENT, "querySelector", 1, (cd_val[]){ cd_v_str(cd_s("form[data-passkey]")) });
    return cd_get_str(CD_RESULT, CD_NONE, (char[2]){0}, 2) > 0;
}

/* A base64url attribute of the clicked form, decoded strictly (the codec the server checks with: the
 * canonical encoding only, no padding, nothing it would write differently). The length, or -1. */
static int attr_bytes(const char *path, uint8_t *out, uint32_t cap) {
    char s[ATTR_MAX];
    uint32_t n = cd_get_str(CD_EVENT, cd_tmpz(path), s, sizeof s);
    if (n == 0 || n >= sizeof s - 1) return -1;
    uint8_t raw[RAW_MAX + 3];   /* +3: b64_decode writes the last group whole */
    int k = b64_decode(s, n, raw, RAW_MAX);
    if (k <= 0 || (uint32_t)k > cap) return -1;
    char again[ATTR_MAX];
    if (b64url_encode(raw, (size_t)k, again, sizeof again) != (int)n) return -1;
    for (uint32_t i = 0; i < n; i++)
        if (again[i] != s[i]) return -1;
    for (int i = 0; i < k; i++) out[i] = raw[i];
    return k;
}

/* A text attribute of the clicked form into out, NUL-terminated (cd_get_str writes the bytes alone, so a buffer
 * that held a longer value before would keep its tail). The length, or 0 for an empty or a too long value. */
static uint32_t attr_text(const char *path, char *out, uint32_t cap) {
    uint32_t n = cd_get_str(CD_EVENT, cd_tmpz(path), out, cap);
    if (n >= cap) n = 0;
    out[n] = 0;
    return n;
}

/* Hides the passkey form for good: the browser cannot do what it was offered for. */
static void give_up(void) {
    if (find_form()) cd_set_bool(CD_RESULT, "hidden", 1);
}

/* Writes bytes into the field `name` of the passkey form as base64url; false when it does not fit the
 * server's cap. Every field is written before the first is submitted: see submit(). */
static bool put(const char *name, const struct cd_passkey_bytes *b) {
    static char enc[FIELD_MAX + 4];
    if (b->len > (FIELD_MAX / 4) * 3) return false;
    int n = b64url_encode(b->p, b->len, enc, sizeof enc);
    if (n < 0 || n > FIELD_MAX) return false;
    char path[64] = "elements.";
    uint32_t i = 9;
    for (const char *p = name; *p && i < sizeof path - 8; p++) path[i++] = *p;
    for (const char *p = ".value"; *p; p++) path[i++] = *p;
    path[i] = 0;
    cd_set_str(CD_RESULT, cd_tmpz(path), cd_tmp(enc, (uint32_t)n));
    return true;
}

static bool fits(const struct cd_passkey_bytes *b) { return b->len <= (FIELD_MAX / 4) * 3 && (b->len * 4 + 2) / 3 <= FIELD_MAX; }

void cd_on_passkey_asserted(uint32_t token, uint32_t status, const struct cd_passkey_result *r) {
    if (token != TOKEN_GET) return;
    if (status == CD_PASSKEY_CANCELLED) return;
    if (status != CD_PASSKEY_DONE) { give_up(); return; }
    if (!fits(&r->id) || !fits(&r->client_data_json) || !fits(&r->authenticator_data) || !fits(&r->signature) ||
        !fits(&r->user_handle)) return;
    if (!find_form()) return;
    if (!put("passkey_id", &r->id) || !put("passkey_client_data", &r->client_data_json) ||
        !put("passkey_auth_data", &r->authenticator_data) || !put("passkey_signature", &r->signature) ||
        !put("passkey_user_handle", &r->user_handle))
        return;
    cd_call(CD_RESULT, "submit");
}

void cd_on_passkey_created(uint32_t token, uint32_t status, const struct cd_passkey_result *r) {
    if (token != TOKEN_CREATE) return;
    if (status == CD_PASSKEY_CANCELLED) return;
    if (status != CD_PASSKEY_DONE) { give_up(); return; }
    if (!fits(&r->client_data_json) || !fits(&r->attestation_object)) return;
    if (!find_form()) return;
    if (!put("passkey_client_data", &r->client_data_json) || !put("passkey_attestation", &r->attestation_object)) return;
    cd_call(CD_RESULT, "submit");
}

static bool streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

/* The COSE algorithms of data-algs, space separated ("-7 -8"). The count. */
static uint32_t read_algs(int32_t *out, uint32_t cap) {
    char s[ATTR_MAX];
    uint32_t n = attr_text("target.form.dataset.algs", s, sizeof s), k = 0;
    for (uint32_t i = 0; i < n && k < cap;) {
        while (i < n && s[i] == ' ') i++;
        if (i >= n) break;
        bool neg = s[i] == '-';
        if (neg) i++;
        int32_t v = 0;
        uint32_t digits = 0;
        while (i < n && s[i] >= '0' && s[i] <= '9' && digits < 6) { v = v * 10 + (s[i] - '0'); i++; digits++; }
        if (digits == 0 || (i < n && s[i] != ' ')) return 0;
        out[k++] = neg ? -v : v;
    }
    return k;
}

/* A click anywhere: only a click on the passkey form's own button does anything. */
static void on_click(const cd_event_rec *, void *) {
    char kind[8], rp[ATTR_MAX], name[ATTR_MAX];
    if (attr_text("target.form.dataset.passkey", kind, sizeof kind) == 0) return;
    bool get = streq(kind, "get"), create = streq(kind, "create");
    if (!get && !create) return;
    cd_prevent_default();   /* the form is submitted by the callback, with the answer in it */
    uint8_t challenge[RAW_MAX];
    int cn = attr_bytes("target.form.dataset.challenge", challenge, sizeof challenge);
    if (cn < 16 || attr_text("target.form.dataset.rpId", rp, sizeof rp) == 0) { give_up(); return; }
    if (get) {
        struct cd_passkey_get_opts o = { .rp_id = rp, .challenge = { challenge, (uint32_t)cn } };
        cd_passkey_get(TOKEN_GET, &o);
        return;
    }
    uint8_t user[RAW_MAX];
    int un = attr_bytes("target.form.dataset.userId", user, sizeof user);
    int32_t algs[ALGS_MAX];
    uint32_t na = read_algs(algs, ALGS_MAX);
    if (un < 1 || un > 64 || na == 0 || attr_text("target.form.dataset.userName", name, sizeof name) == 0) { give_up(); return; }
    struct cd_passkey_create_opts o = {
        .rp_id = rp, .rp_name = rp, .user_id = { user, (uint32_t)un }, .user_name = name, .user_display = name,
        .challenge = { challenge, (uint32_t)cn }, .algs = algs, .nalgs = na,
    };
    cd_passkey_create(TOKEN_CREATE, &o);
}

/* A browser with WebAuthn on a secure context shows the passkey form; any other keeps the page as served. */
void cd_main(void) {
    if (cd_get_num(CD_WINDOW, "isSecureContext") != 1 || cd_get_str(CD_WINDOW, "PublicKeyCredential", (char[2]){0}, 2) == 0) return;
    if (!find_form()) return;
    cd_set_bool(CD_RESULT, "hidden", 0);
    cd_on(CD_DOCUMENT, CD_EV_CLICK, on_click, 0);
}
