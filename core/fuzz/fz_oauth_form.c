// fz_oauth_form.c - the strict form reader and the OAuth parameter set (oauth/form.h) on the bytes
// of a query string or a POST body.
//
// Input: [mode][text], the text an exact-size copy, not NUL-terminated. Mode bit 0 picks the
// target: even is cb_form_each, odd is cb_oauth_params_parse (the rest of the byte is ignored).
// Invariants (each held against a model that reads the same text through cb_form_each):
//   cb_form_each: fewer than CB_FORM_PAIRS_LIMIT pairs reach the callback on success, each with a
//     non-empty key of at most 64 bytes and a value of at most 2048, both NUL-terminated and the
//     value's length the one handed on;
//   cb_oauth_params_parse: when the model sees a known key twice, or a value over its field, the
//     parse refuses, whatever else is in the text; when it sees neither, the parse is accepted and
//     every field holds that key's value (and "" for an absent one), NUL-terminated within its cap,
//     with the present bit set exactly for the keys that appeared; a refusal leaves the struct zero.
#include "fz.h"

#include "oauth/form.h"
#include "util/err.h"

typedef struct {
    int     pairs;
    int     seen[CB_OP_COUNT];
    bool    too_long;   // a known key's value does not fit its field
    char    first[CB_OP_COUNT][CB_FORM_VAL_MAX + 1];
} model;

static int on_pair(const char *k, const char *v, size_t vl, void *ud) {
    model *m = ud;
    FZ_CHECK(k[0] != 0 && strlen(k) <= CB_FORM_KEY_MAX);
    FZ_CHECK(vl == strlen(v) && vl <= CB_FORM_VAL_MAX);
    m->pairs++;
    FZ_CHECK(m->pairs < CB_FORM_PAIRS_LIMIT);
    for (int i = 0; i < CB_OP_COUNT; i++) {
        if (strcmp(k, cb_oauth_param_name((cb_oauth_param)i)) != 0) continue;
        if (m->seen[i]++ == 0) memcpy(m->first[i], v, vl + 1);
        if (vl >= cb_oauth_param_cap((cb_oauth_param)i)) m->too_long = true;
    }
    return CB_OK;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    uint8_t mode = data[0];
    char *text = fz_cstr(data + 1, size - 1);
    size_t n = size - 1;
    static model m;
    memset(&m, 0, sizeof m);
    int rc = cb_form_each(text, n, on_pair, &m);
    FZ_CHECK(rc == CB_OK || rc == CB_E_INVALID);
    if (mode & 1) {
        cb_oauth_params p;
        memset(&p, 0xA5, sizeof p);
        int prc = cb_oauth_params_parse(text, n, &p);
        bool dup = false;
        for (int i = 0; i < CB_OP_COUNT; i++)
            if (m.seen[i] > 1) dup = true;
        if (rc != CB_OK || dup || m.too_long) {
            FZ_CHECK(prc == CB_E_INVALID);
            static const cb_oauth_params zero;
            FZ_CHECK(memcmp(&p, &zero, sizeof p) == 0);
        } else {
            FZ_CHECK(prc == CB_OK);
            for (int i = 0; i < CB_OP_COUNT; i++) {
                const char *f = cb_oauth_params_get(&p, (cb_oauth_param)i);
                FZ_CHECK(memchr(f, 0, cb_oauth_param_cap((cb_oauth_param)i)) != NULL);
                FZ_CHECK(cb_oauth_params_has(&p, (cb_oauth_param)i) == (m.seen[i] == 1));
                FZ_CHECK(strcmp(f, m.seen[i] ? m.first[i] : "") == 0);
            }
        }
        cb_oauth_params_clear(&p);
    }
    free(text);
    return 0;
}
