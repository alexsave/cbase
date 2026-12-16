// unit_oauth_form.c - the strict form reader and the OAuth parameters (oauth/form.h): decoding,
// every refusal, the caps, the duplicate rule, and the wipe.
#include "t.h"

#include "oauth/form.h"
#include "util/err.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    char   log[4096];
    int    n;
    int    stop_at;   // answer this code at the pair of this index (-1: never)
} rec;

static int on_pair(const char *k, const char *v, size_t vl, void *ud) {
    rec *r = ud;
    size_t at = strlen(r->log);
    snprintf(r->log + at, sizeof r->log - at, "[%s=%s|%zu]", k, v, vl);
    if (r->n++ == r->stop_at) return 77;
    return CB_OK;
}

static int each(const char *s, rec *r) {
    memset(r, 0, sizeof *r);
    r->stop_at = -1;
    return cb_form_each(s, s ? strlen(s) : 0, on_pair, r);
}

static void each_decodes(void) {
    rec r;
    T_EQ_INT(each("a=1&b=2", &r), CB_OK);
    T_EQ_STR(r.log, "[a=1|1][b=2|1]");
    T_EQ_INT(each("a=hello+world&b=%41%62%63&c=%2B%26%3D%25", &r), CB_OK);
    T_EQ_STR(r.log, "[a=hello world|11][b=Abc|3][c=+&=%|4]");
    T_EQ_INT(each("a%20b=c+d", &r), CB_OK);
    T_EQ_STR(r.log, "[a b=c d|3]");
    T_EQ_INT(each("a+b=1", &r), CB_OK);                         // a plus is a space in a key too
    T_EQ_STR(r.log, "[a b=1|1]");
    T_EQ_INT(each("a=%e3%81%82", &r), CB_OK);                   // UTF-8 passes through
    T_EQ_STR(r.log, "[a=\xe3\x81\x82|3]");
    T_EQ_INT(each("a=%ff%FE", &r), CB_OK);                      // so do other bytes
    T_EQ_INT(each("", &r), CB_OK);
    T_EQ_STR(r.log, "");
    T_EQ_INT(cb_form_each(NULL, 0, on_pair, &r), CB_OK);
    T_EQ_INT(each("a", &r), CB_OK);                             // no '=': an empty value
    T_EQ_STR(r.log, "[a=|0]");
    T_EQ_INT(each("a=&b", &r), CB_OK);
    T_EQ_STR(r.log, "[a=|0][b=|0]");
    T_EQ_INT(each("a=1=2", &r), CB_OK);                         // the first '=' splits
    T_EQ_STR(r.log, "[a=1=2|3]");
    T_EQ_INT(each("&&a=1&&&b=2&", &r), CB_OK);                  // an empty piece is no pair
    T_EQ_STR(r.log, "[a=1|1][b=2|1]");
    T_EQ_INT(each("&", &r), CB_OK);
    T_EQ_STR(r.log, "");
    T_EQ_INT(each("a=1&a=2", &r), CB_OK);                       // the reader hands on repeats; params refuse them
    T_EQ_STR(r.log, "[a=1|1][a=2|1]");
    const char raw[] = "a=1&b=2";                               // not NUL-terminated, only n bytes read
    T_EQ_INT(cb_form_each(raw, 3, on_pair, &r), CB_OK);
}

static void each_refuses(void) {
    rec r;
    T_EQ_INT(each("a=%zz", &r), CB_E_INVALID);
    T_EQ_INT(each("a=%4", &r), CB_E_INVALID);                   // cut short
    T_EQ_INT(each("a=%", &r), CB_E_INVALID);
    T_EQ_INT(each("a=1%", &r), CB_E_INVALID);
    T_EQ_INT(each("a=%G1", &r), CB_E_INVALID);
    T_EQ_INT(each("a%=1", &r), CB_E_INVALID);                   // in a key
    T_EQ_INT(each("%zz=1", &r), CB_E_INVALID);
    T_EQ_INT(each("a=%00", &r), CB_E_INVALID);                  // a decoded NUL
    T_EQ_INT(each("a=x%00y", &r), CB_E_INVALID);
    T_EQ_INT(each("a%00b=1", &r), CB_E_INVALID);
    T_EQ_INT(each("=1", &r), CB_E_INVALID);                     // an empty key
    T_EQ_INT(each("a=1&=2", &r), CB_E_INVALID);
    T_EQ_STR(r.log, "[a=1|1]");                                 // pairs before a refusal were handed on
    T_EQ_INT(cb_form_each("a=1\0b=2", 7, on_pair, &r), CB_E_INVALID);   // a raw NUL
    T_EQ_INT(cb_form_each("a=1&b=\0", 7, on_pair, &r), CB_E_INVALID);
    T_EQ_INT(cb_form_each("\0a=1", 4, on_pair, &r), CB_E_INVALID);
}

static void each_caps(void) {
    rec r;
    char big[CB_FORM_VAL_MAX + 200];
    char key[CB_FORM_KEY_MAX + 10];
    memset(key, 'k', CB_FORM_KEY_MAX);
    snprintf(key + CB_FORM_KEY_MAX, 10, "=v");
    T_EQ_INT(each(key, &r), CB_OK);                             // 64 bytes of key
    memset(key, 'k', CB_FORM_KEY_MAX + 1);
    snprintf(key + CB_FORM_KEY_MAX + 1, 9, "=v");
    T_EQ_INT(each(key, &r), CB_E_INVALID);                      // 65
    strcpy(big, "a=");
    memset(big + 2, 'v', CB_FORM_VAL_MAX);
    big[2 + CB_FORM_VAL_MAX] = 0;
    T_EQ_INT(each(big, &r), CB_OK);                             // 2048
    T_CHECK(strstr(r.log, "|2048]") != NULL);
    big[2 + CB_FORM_VAL_MAX] = 'v';
    big[3 + CB_FORM_VAL_MAX] = 0;
    T_EQ_INT(each(big, &r), CB_E_INVALID);                      // 2049
    // the cap is on the decoded bytes: 2048 escapes are 6144 raw bytes, and fit
    char esc[3 * CB_FORM_VAL_MAX + 8] = "a=";
    for (int i = 0; i < CB_FORM_VAL_MAX; i++) memcpy(esc + 2 + 3 * i, "%41", 3);
    esc[2 + 3 * CB_FORM_VAL_MAX] = 0;
    T_EQ_INT(each(esc, &r), CB_OK);
    memcpy(esc + 2 + 3 * CB_FORM_VAL_MAX, "%41", 4);
    T_EQ_INT(each(esc, &r), CB_E_INVALID);
    // pairs: 63 are taken, 64 are not
    char many[600] = "";
    for (int i = 0; i < CB_FORM_PAIRS_LIMIT; i++) {
        size_t at = strlen(many);
        snprintf(many + at, sizeof many - at, "%sk%d=v", i ? "&" : "", i);
        if (i == CB_FORM_PAIRS_LIMIT - 2) T_EQ_INT(each(many, &r), CB_OK);
    }
    T_EQ_INT(each(many, &r), CB_E_INVALID);
}

static void each_stops(void) {
    rec r;
    memset(&r, 0, sizeof r);
    r.stop_at = 1;
    T_EQ_INT(cb_form_each("a=1&b=2&c=3", 11, on_pair, &r), 77);
    T_EQ_STR(r.log, "[a=1|1][b=2|1]");                         // nothing after the stop
}

static int parse(const char *s, cb_oauth_params *p) { return cb_oauth_params_parse(s, s ? strlen(s) : 0, p); }

static bool all_zero(const void *p, size_t n) {
    const unsigned char *b = p;
    for (size_t i = 0; i < n; i++)
        if (b[i]) return false;
    return true;
}

static void params_known(void) {
    cb_oauth_params p;
    T_EQ_INT(parse("response_type=code&client_id=abc&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback"
                   "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&state=xyz+1"
                   "&scope=mcp&resource=https%3A%2F%2Fapi.example%2Fmcp", &p), CB_OK);
    T_EQ_STR(p.response_type, "code");
    T_EQ_STR(p.client_id, "abc");
    T_EQ_STR(p.redirect_uri, "https://claude.ai/api/mcp/auth_callback");
    T_EQ_STR(p.code_challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    T_EQ_STR(p.code_challenge_method, "S256");
    T_EQ_STR(p.state, "xyz 1");
    T_EQ_STR(p.scope, "mcp");
    T_EQ_STR(p.resource, "https://api.example/mcp");
    T_CHECK(cb_oauth_params_has(&p, CB_OP_CLIENT_ID) && cb_oauth_params_has(&p, CB_OP_STATE));
    T_CHECK(!cb_oauth_params_has(&p, CB_OP_CODE) && !cb_oauth_params_has(&p, CB_OP_PASSWORD));
    T_EQ_STR(p.code, "");
    T_EQ_INT(parse("grant_type=authorization_code&code=c1&code_verifier=v1&refresh_token=r1&client_secret=s1&token=t1"
                   "&token_type_hint=refresh_token&username=a%40b.example&password=p%26w%3D&csrf=cs&step=login"
                   "&decision=allow&nonce_token=n.t&user=0b9d1f2e-aaaa-4bbb-8ccc-000000000001&invite=AB-CD"
                   "&recovery_code=EF+GH&new_password=n1&new_password2=n2", &p), CB_OK);
    T_EQ_STR(p.grant_type, "authorization_code");
    T_EQ_STR(p.code, "c1");
    T_EQ_STR(p.code_verifier, "v1");
    T_EQ_STR(p.refresh_token, "r1");
    T_EQ_STR(p.client_secret, "s1");
    T_EQ_STR(p.token, "t1");
    T_EQ_STR(p.token_type_hint, "refresh_token");
    T_EQ_STR(p.username, "a@b.example");
    T_EQ_STR(p.password, "p&w=");
    T_EQ_STR(p.csrf, "cs");
    T_EQ_STR(p.step, "login");
    T_EQ_STR(p.decision, "allow");
    T_EQ_STR(p.nonce_token, "n.t");
    T_EQ_STR(p.user, "0b9d1f2e-aaaa-4bbb-8ccc-000000000001");
    T_EQ_STR(p.invite, "AB-CD");
    T_EQ_STR(p.recovery_code, "EF GH");
    T_EQ_STR(p.new_password, "n1");
    T_EQ_STR(p.new_password2, "n2");
    for (int i = 0; i < CB_OP_COUNT; i++) {                      // every key is reachable by name, with its cap
        T_CHECK(cb_oauth_params_has(&p, (cb_oauth_param)i) == (i >= CB_OP_GRANT_TYPE));
        T_CHECK(cb_oauth_param_name((cb_oauth_param)i) != NULL);
        T_CHECK(cb_oauth_param_cap((cb_oauth_param)i) >= 16);
        T_CHECK(cb_oauth_params_get(&p, (cb_oauth_param)i) != NULL);
    }
    T_EQ_STR(cb_oauth_params_get(&p, CB_OP_CODE), "c1");
    T_EQ_STR(cb_oauth_param_name(CB_OP_CODE_VERIFIER), "code_verifier");
    T_EQ_INT(cb_oauth_param_cap(CB_OP_CODE_VERIFIER), 129);
    T_CHECK(cb_oauth_params_get(&p, CB_OP_COUNT) == NULL && cb_oauth_param_cap(CB_OP_COUNT) == 0);
    T_CHECK(cb_oauth_param_name((cb_oauth_param)-1) == NULL);
}

static void params_present_empty(void) {
    cb_oauth_params p;
    T_EQ_INT(parse("state=&scope&code=x", &p), CB_OK);
    T_CHECK(cb_oauth_params_has(&p, CB_OP_STATE) && cb_oauth_params_has(&p, CB_OP_SCOPE));   // present, empty
    T_EQ_STR(p.state, "");
    T_EQ_INT(parse("", &p), CB_OK);
    T_EQ_INT((int)p.present, 0);
    T_EQ_INT(cb_oauth_params_parse(NULL, 0, &p), CB_OK);
}

static void params_ignore_unknown(void) {
    cb_oauth_params p;
    T_EQ_INT(parse("foo=1&foo=2&client_id=abc&Client_Id=x&CLIENT_ID=y&client_id_x=z&x=%41", &p), CB_OK);   // unknown repeats are fine, case matters
    T_EQ_STR(p.client_id, "abc");
    T_EQ_INT(parse("unknown=" "%41%41%41", &p), CB_OK);
}

static void params_refuse_duplicates(void) {
    cb_oauth_params p;
    T_EQ_INT(parse("client_id=a&client_id=b", &p), CB_E_INVALID);
    T_CHECK(all_zero(&p, sizeof p));                             // all or nothing
    T_EQ_INT(parse("client_id=a&client_id=a", &p), CB_E_INVALID); // even the same twice
    T_EQ_INT(parse("state=&state=", &p), CB_E_INVALID);           // even empty ones
    T_EQ_INT(parse("client_id=a&x=1&redirect_uri=r&client_id=b", &p), CB_E_INVALID);   // apart
    T_EQ_INT(parse("a=1&redirect_uri=r&code_challenge=c&redirect_uri=r2", &p), CB_E_INVALID);
    T_EQ_INT(parse("%63lient_id=a&client_id=b", &p), CB_E_INVALID);   // a key spelled with an escape
    T_EQ_INT(parse("password=a&password=b", &p), CB_E_INVALID);
    for (int i = 0; i < CB_OP_COUNT; i++) {                      // every known key
        char q[200];
        snprintf(q, sizeof q, "%s=1&%s=1", cb_oauth_param_name((cb_oauth_param)i), cb_oauth_param_name((cb_oauth_param)i));
        T_EQ_INT(parse(q, &p), CB_E_INVALID);
        snprintf(q, sizeof q, "%s=1", cb_oauth_param_name((cb_oauth_param)i));
        T_EQ_INT(parse(q, &p), CB_OK);
        T_CHECK(cb_oauth_params_has(&p, (cb_oauth_param)i));
    }
}

static void params_caps(void) {
    cb_oauth_params p;
    for (int i = 0; i < CB_OP_COUNT; i++) {
        size_t cap = cb_oauth_param_cap((cb_oauth_param)i);
        char *q = malloc(cap + 100);
        int at = snprintf(q, 100, "%s=", cb_oauth_param_name((cb_oauth_param)i));
        memset(q + at, 'x', cap - 1);
        q[at + (int)cap - 1] = 0;
        T_EQ_INT(parse(q, &p), CB_OK);                           // cap - 1 bytes fit
        T_EQ_INT(strlen(cb_oauth_params_get(&p, (cb_oauth_param)i)), cap - 1);
        q[at + (int)cap - 1] = 'x';
        q[at + (int)cap] = 0;
        T_EQ_INT(parse(q, &p), CB_E_INVALID);                    // cap bytes do not: never a cut
        T_CHECK(all_zero(&p, sizeof p));
        free(q);
    }
    T_EQ_INT(parse("a=%zz&client_id=x", &p), CB_E_INVALID);      // a bad escape in an unknown key still refuses
    T_EQ_INT(parse("client_id=x&a=%00", &p), CB_E_INVALID);
    T_CHECK(all_zero(&p, sizeof p));
    T_EQ_INT(parse("client_id=a%00b", &p), CB_E_INVALID);
}

static void params_clear(void) {
    cb_oauth_params p;
    T_EQ_INT(parse("password=hunter2&client_secret=s3cret&code_verifier=v", &p), CB_OK);
    T_CHECK(p.present != 0);
    cb_oauth_params_clear(&p);
    T_CHECK(all_zero(&p, sizeof p));
    T_CHECK(!cb_oauth_params_has(&p, CB_OP_PASSWORD));
    T_EQ_STR(p.password, "");
}

int main(void) {
    T_RUN(each_decodes);
    T_RUN(each_refuses);
    T_RUN(each_caps);
    T_RUN(each_stops);
    T_RUN(params_known);
    T_RUN(params_present_empty);
    T_RUN(params_ignore_unknown);
    T_RUN(params_refuse_duplicates);
    T_RUN(params_caps);
    T_RUN(params_clear);
    return T_DONE();
}
