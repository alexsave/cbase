// unit_signup_cli.c - `cbase reset-user` and `cbase invite` (signup_cli.h) run in process against an account made
// here: the account is found by its name and by its id, its one-time password is the one line on stdout and asks for
// a new password at the next sign-in, and an invite printed is one a sign-up takes. Their exits and refusals as an
// operator meets them (usage, no such account, a serve beside) are smoke_boot.c's.
#include "t.h"
#include "lib_proc.h"
#include "lib_platform_store.h"
#include "cbase/app.h"
#include "cbase/provider.h"

#include "auth/auth.h"
#include "auth/auth_http.h"
#include "auth/names.h"
#include "cbase/auth_wire.h"
#include "signup_cli.h"
#include "util/err.h"
#include "util/log.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DOMAIN "accounts.example"
static const cb_app APP = { .name = "unit-signup-cli", .account_domain = DOMAIN };
static char g_db[512], g_out[512];
static bool g_invites;   // with_auth's CBASE_SIGNUP_INVITES

// Runs the subcommand with stdout into g_out (whole); its exit status.
static int run(const char *a1, const char *a2) {
    char *argv[] = { "cbase", (char *)a1, (char *)a2, NULL };
    int argc = a2 ? 3 : 2;
    char path[600];
    snprintf(path, sizeof path, "%s.out", g_db);
    fflush(stdout);
    int saved = dup(1);
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    T_CHECK(saved >= 0 && fd >= 0);
    dup2(fd, 1);
    T_CHECK(cb_signup_cli_is(argc, argv));
    int st = cb_signup_cli(&cb_provider_local, &APP, argc, argv);
    fflush(stdout);
    dup2(saved, 1);
    close(saved);
    ssize_t n = pread(fd, g_out, sizeof g_out - 1, 0);
    g_out[n > 0 ? n : 0] = 0;
    close(fd);
    return st;
}

// The store and an account system over it, as a test opens them (the subcommand opens its own).
static void with_auth(void (*fn)(cb_auth *a, cb_store *s, void *ud), void *ud) {
    cb_config cfg;
    memset(&cfg, 0, sizeof cfg);
    strcpy(cfg.jwt_secret, "unit-signup-cli-secret-with-enough-bytes");
    cfg.jwt_ttl_s = 3600;
    cfg.signup_invites = g_invites;
    cb_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.cfg = &cfg;
    ctx.prov = &cb_provider_local;
    T_EQ_INT(t_open_sqlite(g_db, &ctx.store), CB_OK);
    T_EQ_INT(cb_auth_new(&ctx, &ctx.auth), CB_OK);
    fn(ctx.auth, ctx.store, ud);
    cb_auth_free(ctx.auth);
    cb_store_close(ctx.store);
}

// The email a name derives, as sign-up's routes derive it (auth_http.h cb_auth_name_email).
static char g_anna[CB_EMAIL_MAX + 1], g_bert[CB_EMAIL_MAX + 1];
static void email_of(const char *name, char *out) {
    char canon[CBW_NAME_MAX * 2 + 8];
    int cn = cb_name_case(name, strlen(name), canon, sizeof canon);
    T_CHECK(cn > 0);
    T_CHECK(cb_auth_name_email(DOMAIN, canon, (size_t)cn, out) >= 0);
}

static void make_anna(cb_auth *a, cb_store *s, void *ud) {
    cb_session ss;
    T_EQ_INT(cb_auth_signup(a, g_anna, "a-long-password", "ANNA", &ss), CB_OK);
    snprintf(ud, 64, "%s", ss.user.id);
}

typedef struct { const char *pw; int want; } signin_case;
static void signin_with(cb_auth *a, cb_store *s, void *ud) {
    const signin_case *c = ud;
    cb_session ss;
    T_EQ_INT(cb_auth_signin(a, g_anna, c->pw, &ss), c->want);
}

static void take_invite(cb_auth *a, cb_store *s, void *ud) {
    cb_signup_opts o = { .invite = ud };
    T_EQ_INT(cb_auth_signup_with(a, g_bert, "a-long-password", "BERT", &o, NULL), CB_OK);
}

static void reset_user_by_name_and_id(void) {
    char dir[400];
    T_EQ_INT(tp_tempdir(dir, sizeof dir), 0);
    snprintf(g_db, sizeof g_db, "%s/cli.sqlite", dir);
    setenv("CBASE_DB", g_db, 1);
    setenv("CBASE_STORE", "sqlite", 1);
    setenv("CBASE_DEV", "1", 1);
    email_of("ANNA", g_anna);
    email_of("BERT", g_bert);
    char id[64];
    with_auth(make_anna, id);
    // By name, in any case: one line, the one-time password.
    T_EQ_INT(run("reset-user", "anna"), 0);
    T_EQ_INT(strlen(g_out), 24);
    T_EQ_INT(g_out[23], '\n');
    g_out[23] = 0;
    char one[CB_CODE_TEXT];
    snprintf(one, sizeof one, "%s", g_out);
    signin_case old = { "a-long-password", CB_AUTH_E_BAD_LOGIN }, fresh = { one, CB_AUTH_E_MUST_RESET };
    with_auth(signin_with, &old);
    with_auth(signin_with, &fresh);
    // By id: a new one, and the first is no more.
    T_EQ_INT(run("reset-user", id), 0);
    g_out[23] = 0;
    T_CHECK(strcmp(g_out, one) != 0);
    signin_case first = { one, CB_AUTH_E_BAD_LOGIN }, second = { g_out, CB_AUTH_E_MUST_RESET };
    with_auth(signin_with, &first);
    with_auth(signin_with, &second);
    T_EQ_INT(run("reset-user", "bert"), 1);
    T_EQ_STR(g_out, "");
    T_EQ_INT(run("reset-user", "00000000-0000-4000-8000-000000000000"), 1);
    // An invite printed is one a sign-up takes (invites on).
    setenv("CBASE_SIGNUP_INVITES", "1", 1);
    T_EQ_INT(run("invite", NULL), 0);
    T_EQ_INT(strlen(g_out), 24);
    g_out[23] = 0;
    char inv[CB_CODE_TEXT];
    snprintf(inv, sizeof inv, "%s", g_out);
    g_invites = true;
    with_auth(take_invite, inv);
    unsetenv("CBASE_SIGNUP_INVITES");
}

int main(void) {
    cb_log_init(CB_LOG_ERROR, 0);
    T_RUN(reset_user_by_name_and_id);
    return T_DONE();
}
