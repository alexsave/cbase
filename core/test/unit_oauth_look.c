// unit_oauth_look.c - a product's look on the OAuth pages (cbase/app.h cb_oauth_look, oauth/oauth_pages.h): what it puts on
// each page, that nothing in it or from a client leaves its place, the one thing a mark adds to the policy, boot's check, and
// cb_page_notice. The pages with no look are unit_oauth_passkey.c's goldens; the routes are unit_oauth_flow.c's.
#include "t.h"
#include "boot.h"
#include "cbase/provider.h"
#include "config.h"
#include "ctx.h"
#include "net/http.h"
#include "oauth/oauth_pages.h"
#include "util/err.h"
#include "util/str.h"

#include <string.h>

static const cb_oauth_look_row DOES[] = { { "Sees", "All of it & more" }, { "Changes", "Some <of> it" } };
static const cb_oauth_look_colors COLORS = { true, "#010101", "#020202", "#030303", "#040404", "#050505", "#060606", "#070707", "#080808", "#090909" };

static cb_oauth_look look(void) {
    return (cb_oauth_look){ .name = "Acme & Co", .mark = "/brand/mark.svg", .mark_w = 200, .mark_h = 100, .does = DOES, .n_does = 2,
                            .font = "Menlo, \"Two Words\", monospace", .font_px = 13, .radius_px = 2, .colors = &COLORS };
}

static cb_page_view view(const cb_oauth_look *l) {
    cb_page_view v;
    memset(&v, 0, sizeof v);
    v.face.look = l;
    snprintf(v.face.base_url, sizeof v.face.base_url, "https://api.example/pre");
    v.client_id = "c_A";
    v.redirect_uri = "https://claude.ai/cb";
    v.authorize_url = "https://api.example/pre/authorize";
    v.scope = "mcp";
    v.client_name = "Claude";
    v.redirect_host = "claude.ai";
    v.username = "ada";
    return v;
}

static cb_buf g_b;
static const char *page(void (*draw)(cb_buf *, const cb_page_view *), const cb_page_view *v) {
    cb_buf_free(&g_b);
    cb_buf_init(&g_b);
    draw(&g_b, v);
    return cb_buf_cstr(&g_b);
}
static bool has(const char *s) { return strstr(cb_buf_cstr(&g_b), s) != NULL; }

static void the_look_is_on_every_page(void) {
    cb_oauth_look l = look();
    cb_page_view v = view(&l);
    static const char VARS[] =
        "<style>:root{color-scheme:dark;--bg:#010101;--field:#020202;--text:#030303;--muted:#040404;--line:#050505;--edge:#060606;"
        "--button:#070707;--on-button:#080808;--error:#090909}:root{--ff:Menlo, \"Two Words\", monospace;--fs:13px;--r:2px}";
    static const char MARK[] = "<img class=\"mark\" src=\"https://api.example/pre/brand/mark.svg\" width=\"200\" height=\"100\" alt=\"Acme &amp; Co\">";
    page(cb_page_login, &v);
    T_CHECK(has(VARS) && has(MARK) && has("<title>Sign in - Acme &amp; Co</title>") && has("content=\"dark\""));
    T_CHECK(has("asks to use your Acme &amp; Co. It sends you back to <strong class=\"host\">claude.ai</strong>."));
    page(cb_page_consent, &v);
    T_CHECK(has(VARS) && has(MARK) && has("<title>Allow access - Acme &amp; Co</title>"));
    T_CHECK(has("<h1>Allow this app to use your Acme &amp; Co?</h1>"));
    T_CHECK(has("The app chose this name. Acme &amp; Co has not checked it."));
    T_CHECK(has("<div><dt>Sees</dt><dd>All of it &amp; more</dd></div>\n<div><dt>Changes</dt><dd>Some &lt;of&gt; it</dd></div>\n"
                "<div><dt>Keeps</dt><dd>This access, until it is ended</dd></div>"));
    T_CHECK(!has("This service"));   // the product's rows stand in for the neutral one
    cb_buf_free(&g_b);
    cb_buf_init(&g_b);
    cb_page_message(&g_b, &v.face, "Head <1>", "Text & more");
    T_CHECK(has(VARS) && has(MARK) && has("<title>Head &lt;1&gt; - Acme &amp; Co</title>"));
    T_CHECK(has("<h1>Head &lt;1&gt;</h1>\n<p class=\"muted\">Text &amp; more</p>"));
    // No mark: the name, in text, and no image.
    l.mark = NULL;
    page(cb_page_login, &v);
    T_CHECK(has("<p class=\"product\">Acme &amp; Co</p>") && !has("<img") && has("<h1>Sign in</h1>"));
    // No colors: the neutral ones, light and dark.
    l.colors = NULL;
    page(cb_page_login, &v);
    T_CHECK(has("content=\"light dark\"") && has("@media (prefers-color-scheme:dark)"));
}

// The rows speak for the scope "mcp" alone: another scope is shown by its name, so a product cannot hide one.
static void another_scope_is_shown(void) {
    cb_oauth_look l = look();
    cb_page_view v = view(&l);
    v.scope = "admin mcp x<y";
    page(cb_page_consent, &v);
    T_CHECK(has("<div><dt>Scope</dt><dd>admin</dd></div>\n<div><dt>Sees</dt>"));
    T_CHECK(has("<div><dt>Scope</dt><dd>x&lt;y</dd></div>\n<div><dt>Keeps</dt>"));
    v.scope = "admin";
    page(cb_page_consent, &v);
    T_CHECK(has("<dt>Scope</dt><dd>admin</dd>") && !has("<dt>Sees</dt>"));
}

// What a client chose for its name stays text, inside an element that keeps its writing direction; Deny comes first, and has
// the class of no smaller button.
static void a_hostile_name_stays_in_its_place(void) {
    cb_oauth_look l = look();
    cb_page_view v = view(&l);
    v.client_name = "</bdi><b>\xe2\x80\xae" "\"'&";
    static const char WANT[] = "<strong><bdi>&lt;/bdi&gt;&lt;b&gt;\xe2\x80\xae&quot;&#39;&amp;</bdi></strong>";
    page(cb_page_login, &v);
    T_CHECK(has(WANT) && !has("<b>"));
    page(cb_page_consent, &v);
    T_CHECK(has(WANT) && !has("<b>"));
    T_CHECK(has("<div class=\"pair\"><button type=\"submit\" name=\"decision\" value=\"deny\" class=\"deny\">Deny</button>"
                "<button type=\"submit\" name=\"decision\" value=\"allow\">Allow</button></div>"));
    T_CHECK(has(".pair{display:grid;grid-template-columns:1fr 1fr;"));
}

#define HEAD_ "default-src 'none'; style-src 'unsafe-inline'"
#define TAIL_ "; frame-ancestors 'none'; base-uri 'none'"
static void the_policy_gains_img_src_self_and_nothing_else(void) {
    cb_buf b;
    cb_buf_init(&b);
    T_CHECK(cb_page_csp(&b, "https://claude.ai/cb", CB_PAGE_IMAGES));
    T_EQ_STR(cb_buf_cstr(&b), HEAD_ "; img-src 'self'; form-action 'self' https://claude.ai/cb" TAIL_);
    cb_buf_free(&b);
    cb_buf_init(&b);
    T_CHECK(!cb_page_csp(&b, NULL, CB_PAGE_IMAGES | CB_PAGE_CLIENT));   // no redirect: no script either
    T_EQ_STR(cb_buf_cstr(&b), HEAD_ "; img-src 'self'; form-action 'self'" TAIL_);
    cb_buf_free(&b);
    cb_buf_init(&b);
    T_CHECK(cb_page_csp(&b, "https://claude.ai/cb", CB_PAGE_IMAGES | CB_PAGE_CLIENT));
    T_CHECK(strncmp(cb_buf_cstr(&b), HEAD_ "; img-src 'self'; script-src 'sha256-", strlen(HEAD_) + 37) == 0);
    cb_buf_free(&b);
    cb_oauth_look l = look();
    cb_page_face f = { .look = &l };
    T_EQ_INT(cb_page_face_parts(&f), CB_PAGE_IMAGES);
    l.mark = NULL;
    T_EQ_INT(cb_page_face_parts(&f), 0);
    f.look = NULL;
    T_EQ_INT(cb_page_face_parts(&f), 0);
}

static char g_err[512];
static int check(const cb_oauth_look *l) {
    cb_app app;
    memset(&app, 0, sizeof app);
    app.name = "acme";
    app.oauth_look = l;
    g_err[0] = 0;
    return cb_oauth_look_check(&app, g_err, sizeof g_err);
}
#define REFUSED(l, why) do { T_EQ_INT(check(&(l)), CB_E_INVALID); T_CHECK(strstr(g_err, "the app acme's oauth_look has ") && strstr(g_err, why)); } while (0)

static void boot_refuses_a_bad_look(void) {
    T_EQ_INT(check(NULL), CB_OK);
    const cb_oauth_look good = look();
    T_EQ_INT(check(&good), CB_OK);
    cb_oauth_look l = { .name = "x" };   // the name alone is a look
    T_EQ_INT(check(&l), CB_OK);
    l.name = "";
    REFUSED(l, "no name");
    static const char *const MARKS[] = { "brand/m.svg", "//evil.example/m.svg", "https://evil.example/m.svg", "/m.svg\" onerror=\"x", "/m.svg?x", "" };
    for (size_t i = 0; i < sizeof MARKS / sizeof MARKS[0]; i++) {
        l = good;
        l.mark = MARKS[i];
        REFUSED(l, "a mark that is not a path");
    }
    l = good; l.mark_w = 0; REFUSED(l, "mark_w");
    l = good; l.mark_h = -1; REFUSED(l, "mark_h");
    static const char *const FONTS[] = { "a;b", "a}b", "a</style>", "a'b", "a\\b", "url(x)" };
    for (size_t i = 0; i < sizeof FONTS / sizeof FONTS[0]; i++) {
        l = good;
        l.font = FONTS[i];
        REFUSED(l, "a font");
    }
    l = good; l.font_px = 10; REFUSED(l, "font_px");
    l = good; l.font_px = 21; REFUSED(l, "font_px");
    l = good; l.radius_px = 21; REFUSED(l, "radius_px");
    l = good; l.radius_px = -1; REFUSED(l, "radius_px");
    l = good; l.n_does = 9; REFUSED(l, "does");
    l = good; l.does = NULL; REFUSED(l, "does");
    l = good; l.n_does = 0; REFUSED(l, "does");
    cb_oauth_look_row row = { "Ten chars!", "x" };
    l = good; l.does = &row; l.n_does = 1; REFUSED(l, "a row");
    row = (cb_oauth_look_row){ "Nine char", "x" }; T_EQ_INT(check(&l), CB_OK);
    row.text = ""; REFUSED(l, "a row");
    row = (cb_oauth_look_row){ "", "x" }; REFUSED(l, "a row");
    // Each of the nine colors is held.
    for (int i = 0; i < 9; i++) {
        static const char *const BAD[] = { NULL, "red", "#12345", "#1234567", "#12345g", "0123456" };
        for (size_t k = 0; k < sizeof BAD / sizeof BAD[0]; k++) {
            cb_oauth_look_colors c = COLORS;
            const char **const each[] = { &c.bg, &c.field, &c.text, &c.muted, &c.line, &c.edge, &c.button, &c.on_button, &c.error };
            *each[i] = BAD[k];
            l = good;
            l.colors = &c;
            REFUSED(l, "a color");
        }
    }
}

// Boot runs that check, before it opens anything.
static void boot_runs_the_check(void) {
    cb_app app;
    memset(&app, 0, sizeof app);
    app.name = "acme";
    cb_oauth_look l = look();
    l.name = NULL;
    app.oauth_look = &l;
    cb_provider prov;
    memset(&prov, 0, sizeof prov);
    prov.name = prov.mode = "test";
    prov.flags = CB_PROV_TEST_CLOCK;
    prov.store = "sqlite";
    static cb_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.clock_speedup = 1;
    cb_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.cfg = &cfg;
    ctx.prov = &prov;
    ctx.app = &app;
    char err[512] = "";
    T_EQ_INT(cb_boot(&ctx, err, sizeof err), CB_E_INVALID);
    T_EQ_STR(err, "the app acme's oauth_look has no name");
    T_CHECK(ctx.store == NULL && ctx.auth == NULL && ctx.router == NULL);
    cb_unboot(&ctx);
}

// cb_page_notice: the page in the server's look, with every header of a page.
static void a_notice_is_a_page(void) {
    static cb_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cb_strlcpy(cfg.public_url, "https://api.example/pre/", sizeof cfg.public_url);
    const cb_oauth_look l = look();
    cb_app app;
    memset(&app, 0, sizeof app);
    app.oauth_look = &l;
    cb_ctx ctx = { .cfg = &cfg, .app = &app };
    cb_http_res res;
    cb_res_init(&res);
    cb_page_notice(&ctx, &res, 400, "Not <linked>", "It said \"no\"");
    T_EQ_INT(res.status, 400);
    const char *h = cb_buf_cstr(&res.headers), *b = cb_buf_cstr(&res.body);
    T_CHECK(strstr(b, "<h1>Not &lt;linked&gt;</h1>\n<p class=\"muted\">It said &quot;no&quot;</p>") != NULL);
    T_CHECK(strstr(b, "src=\"https://api.example/pre/brand/mark.svg\"") != NULL);
    static const char *const WANT[] = {
        "Content-Type: text/html; charset=utf-8\r\n", "Cache-Control: no-store\r\n", "Pragma: no-cache\r\n", "X-Frame-Options: DENY\r\n",
        "Referrer-Policy: no-referrer\r\n", "X-Content-Type-Options: nosniff\r\n",
        "Content-Security-Policy: " HEAD_ "; img-src 'self'; form-action 'self'" TAIL_ "\r\n",
    };
    for (size_t i = 0; i < sizeof WANT / sizeof WANT[0]; i++) {
        if (!strstr(h, WANT[i])) fprintf(stderr, "missing: %s", WANT[i]);
        T_CHECK(strstr(h, WANT[i]) != NULL);
    }
    cb_res_free(&res);
    // No look: the plain policy.
    app.oauth_look = NULL;
    cb_res_init(&res);
    cb_page_notice(&ctx, &res, 200, "Done", "Close this page.");
    T_CHECK(strstr(cb_buf_cstr(&res.headers), "Content-Security-Policy: " CB_PAGE_CSP "\r\n") != NULL);
    T_CHECK(strstr(cb_buf_cstr(&res.body), "<title>Done</title>") && !strstr(cb_buf_cstr(&res.body), "<img"));
    cb_res_free(&res);
}

int main(void) {
    T_RUN(the_look_is_on_every_page);
    T_RUN(another_scope_is_shown);
    T_RUN(a_hostile_name_stays_in_its_place);
    T_RUN(the_policy_gains_img_src_self_and_nothing_else);
    T_RUN(boot_refuses_a_bad_look);
    T_RUN(boot_runs_the_check);
    T_RUN(a_notice_is_a_page);
    cb_buf_free(&g_b);
    return T_DONE();
}
