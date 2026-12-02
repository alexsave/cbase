// fz_oauth_register.c - an RFC 7591 registration request (core_json.h cb_js_oauth_register): the one
// unauthenticated JSON body the server reads, from anyone, before a person has signed in.
//
// The input is the request body, whole (an exact-size copy, not NUL-terminated).
// Invariants: the answer is one of the three codes; a refusal leaves the struct zero but for its
// sentence, which is set; an accepted request holds 1..5 redirect URIs of 1..255 bytes, a name of at
// most 100 bytes and a scope of at most 256, none with a control byte (a NUL included, so each text
// is its strlen; the name and the scope are well-formed UTF-8), an auth method and an application type from their lists, why NULL; and the
// registration answer written from those values is valid JSON that names as many redirect URIs.
#include "fz.h"

#include "core_json.h"
#include "util/err.h"
#include "util/json.h"

// Well-formed UTF-8 by Unicode's Table 3-7, written as the byte ranges of each sequence.
static bool utf8_ok(const unsigned char *s, size_t n) {
    for (size_t i = 0; i < n;) {
        unsigned char c = s[i];
        size_t k;
        unsigned char lo = 0x80, hi = 0xBF;
        if (c <= 0x7F) { i++; continue; }
        else if (c >= 0xC2 && c <= 0xDF) k = 1;
        else if (c >= 0xE0 && c <= 0xEF) { k = 2; if (c == 0xE0) lo = 0xA0; if (c == 0xED) hi = 0x9F; }
        else if (c >= 0xF0 && c <= 0xF4) { k = 3; if (c == 0xF0) lo = 0x90; if (c == 0xF4) hi = 0x8F; }
        else return false;
        if (i + k >= n) return false;
        if (s[i + 1] < lo || s[i + 1] > hi) return false;
        for (size_t j = 2; j <= k; j++)
            if (s[i + j] < 0x80 || s[i + j] > 0xBF) return false;
        i += k + 1;
    }
    return true;
}

static bool clean(const char *s, size_t max) {
    size_t n = strlen(s);
    if (n > max) return false;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)s[i] < 0x20 || s[i] == 0x7f) return false;
    return true;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    uint8_t *body = fz_dup(data, size);
    cb_oauth_register_req r;
    memset(&r, 0xA5, sizeof r);
    cb_oauth_reg_err e = cb_js_oauth_register((const char *)body, size, &r);
    FZ_CHECK(e == CB_OAUTH_REG_OK || e == CB_OAUTH_REG_INVALID_REDIRECT_URI || e == CB_OAUTH_REG_INVALID_CLIENT_METADATA);
    if (e != CB_OAUTH_REG_OK) {
        FZ_CHECK(r.why != NULL && r.why[0]);
        cb_oauth_register_req z;
        memset(&z, 0, sizeof z);
        z.why = r.why;
        FZ_CHECK(memcmp(&z, &r, sizeof z) == 0);
    } else {
        FZ_CHECK(r.why == NULL);
        FZ_CHECK(r.n_redirect_uris >= 1 && r.n_redirect_uris <= CB_OAUTH_REDIRECT_URIS_MAX);
        const char *uris[CB_OAUTH_REDIRECT_URIS_MAX];
        for (int i = 0; i < r.n_redirect_uris; i++) {
            FZ_CHECK(r.redirect_uris[i][0] != 0 && clean(r.redirect_uris[i], CB_OAUTH_REDIRECT_URI_MAX));
            uris[i] = r.redirect_uris[i];
        }
        FZ_CHECK(clean(r.client_name, CB_OAUTH_CLIENT_NAME_MAX) && clean(r.scope, CB_OAUTH_SCOPE_MAX));
        FZ_CHECK(!strcmp(r.token_endpoint_auth_method, "none") || !strcmp(r.token_endpoint_auth_method, "client_secret_post") ||
                 !strcmp(r.token_endpoint_auth_method, "client_secret_basic"));
        FZ_CHECK(utf8_ok((const unsigned char *)r.client_name, strlen(r.client_name)));
        FZ_CHECK(utf8_ok((const unsigned char *)r.scope, strlen(r.scope)));
        FZ_CHECK(!strcmp(r.application_type, "web") || !strcmp(r.application_type, "native"));
        cb_js_oauth_client c = { .client_id = "cid", .issued_at_s = 1, .client_secret = "sec", .client_name = r.client_name[0] ? r.client_name : NULL,
                                 .redirect_uris = uris, .n_redirect_uris = r.n_redirect_uris, .refresh_token = r.refresh_token,
                                 .token_endpoint_auth_method = r.token_endpoint_auth_method, .application_type = r.application_type,
                                 .scope = r.scope[0] ? r.scope : NULL };
        cb_buf out;
        cb_buf_init(&out);
        FZ_CHECK(cb_js_oauth_registration(&out, &c) == CB_OK);
        FZ_CHECK(cb_json_valid(cb_buf_cstr(&out), out.len) && cb_json_array_len(cb_buf_cstr(&out), out.len, "redirect_uris") == r.n_redirect_uris);
        cb_buf_free(&out);
        // A member given twice is refused wherever the first one stood: two scopes before the final brace.
        size_t last = size;
        while (last > 0 && body[last - 1] != '}') last--;
        if (last > 0) {
            static const char dup[] = ",\"scope\":\"x\",\"scope\":\"y\"}";
            uint8_t *twice = malloc(last - 1 + sizeof dup);
            if (!twice) abort();
            memcpy(twice, body, last - 1);
            memcpy(twice + last - 1, dup, sizeof dup - 1);
            cb_oauth_register_req r2;
            FZ_CHECK(cb_js_oauth_register((const char *)twice, last - 1 + sizeof dup - 1, &r2) == CB_OAUTH_REG_INVALID_CLIENT_METADATA);
            free(twice);
        }
    }
    free(body);
    return 0;
}
