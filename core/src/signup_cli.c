// signup_cli.c - `cbase invite` and `cbase reset-user` (signup_cli.h).
#include "signup_cli.h"

#include "auth/auth.h"
#include "auth/auth_http.h"
#include "auth/names.h"
#include "boot.h"
#include "cbase/app.h"
#include "cbase/auth_wire.h"
#include "cbase/provider.h"
#include "config.h"
#include "num_parse.h"
#include "store/store.h"
#include "util/err.h"
#include "util/log.h"
#include "util/uuid.h"

#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool cb_signup_cli_is(int argc, char **argv) {
    return argc >= 2 && (strcmp(argv[1], "invite") == 0 || strcmp(argv[1], "reset-user") == 0);
}

static int usage(void) {
    fprintf(stderr, "usage: cbase invite [n]             (n new sign-up invites, 1 to 100)\n"
                    "       cbase reset-user <name|id>   (a one-time password for one account; serve stopped)\n");
    return 2;
}

// The configuration and the store, as serve opens them. 0, or the exit status with its line said.
static int open_store(const cb_provider *prov, const cb_app *app, cb_config *cfg, cb_store **out) {
    char err[512];
    *out = NULL;
    if (cb_config_load(cfg, app, err, sizeof err) != CB_OK) { fprintf(stderr, "cbase: %s\n", err); return 2; }
    if (app && app->storeless) { fprintf(stderr, "cbase: the app keeps no platform store, so it has no accounts\n"); return 1; }
    cb_log_init(cfg->log_level, 0);
    const char *store = cfg->store[0] ? cfg->store : prov->store;
    int rc = cb_store_open_named(store, prov->store, cfg->db_path, cfg->table, out);
    if (rc != CB_OK) {
        fprintf(stderr, "cbase: store %s: %s\n", store, cb_strerror(rc));
        return 1;
    }
    return 0;
}

static int invite(const cb_provider *prov, const cb_app *app, int argc, char **argv) {
    int64_t n = 1;
    if (argc > 3 || (argc == 3 && !num_parse_i64_cstr(argv[2], 1, CB_INVITES_MAX, &n))) return usage();
    cb_config cfg;
    cb_store *s;
    int st = open_store(prov, app, &cfg, &s);
    if (st) return st;
    char (*codes)[CB_CODE_TEXT] = calloc((size_t)n, sizeof *codes);
    int rc = codes ? cb_auth_invites_make(s, (int)n, cb_auth_now(), codes) : CB_E_NOMEM;
    if (rc == CB_E_NOTIMPL) fprintf(stderr, "cbase: the store (%s) keeps no invites: use the SQL store\n", s->ops->name);
    else if (rc != CB_OK) fprintf(stderr, "cbase: invites: %s\n", cb_strerror(rc));
    else {
        for (int64_t i = 0; i < n; i++) printf("%s\n", codes[i]);
        fflush(stdout);
        CB_WARN("admin", "%d sign-up invites made (cbase invite)", (int)n);
        if (!cfg.signup_invites) fprintf(stderr, "cbase: CBASE_SIGNUP_INVITES is off: sign-up takes no invite until it is on\n");
    }
    if (codes) OPENSSL_cleanse(codes, (size_t)n * sizeof *codes);
    free(codes);
    cb_store_close(s);
    return rc == CB_OK ? 0 : 1;
}

// The account `who` names: its id when it is one, else the name, as sign-in reads one (auth_http.h). CB_OK and the id.
static int account_of(const cb_app *app, cb_store *s, const char *who, char id[CB_UUID_LEN + 1]) {
    cb_user_row u;
    if (cb_uuid_valid(who, strlen(who))) {
        int rc = CB_STORE_CALL(s, user_get, who, &u);
        if (rc == CB_OK) snprintf(id, CB_UUID_LEN + 1, "%s", u.id);
        return rc;
    }
    const char *domain = app ? app->account_domain : NULL;
    if (!domain || !domain[0]) return CB_E_NOT_FOUND;   // no names without an account domain: an id only
    char canon[CBW_NAME_MAX * 2 + 8], email[CB_EMAIL_MAX + 1];
    int cn = cb_name_case(who, strlen(who), canon, sizeof canon);
    if (cn <= 0 || cn > CBW_NAME_MAX || cb_auth_name_email(domain, canon, (size_t)cn, email) < 0) return CB_E_NOT_FOUND;
    int rc = CB_STORE_CALL(s, user_by_email, email, &u);
    if (rc == CB_OK) snprintf(id, CB_UUID_LEN + 1, "%s", u.id);
    return rc;
}

static int reset_user(const cb_provider *prov, const cb_app *app, int argc, char **argv) {
    if (argc != 3 || !argv[2][0]) return usage();
    cb_config cfg;
    char err[512];
    if (cb_config_load(&cfg, app, err, sizeof err) != CB_OK) { fprintf(stderr, "cbase: %s\n", err); return 2; }
    // Never beside a serve: its live sessions are in its memory (boot.c ONE INSTANCE).
    if (cb_boot_claim_instance(cfg.db_path, err, sizeof err) != CB_OK) {
        fprintf(stderr, "cbase: %s: stop it first, or reset through it (POST /admin/api/users/reset)\n", err);
        return 1;
    }
    cb_store *s;
    int st = open_store(prov, app, &cfg, &s);
    if (st) { cb_boot_release_instance(); return st; }
    char id[CB_UUID_LEN + 1], one[CB_CODE_TEXT];
    int rc = account_of(app, s, argv[2], id);
    if (rc == CB_OK) rc = cb_auth_store_reset(s, id, one);
    if (rc == CB_E_NOT_FOUND) fprintf(stderr, "cbase: no account is named %s\n", argv[2]);
    else if (rc == CB_E_NOTIMPL) fprintf(stderr, "cbase: the store (%s) cannot reset an account: use the SQL store\n", s->ops->name);
    else if (rc != CB_OK) fprintf(stderr, "cbase: reset: %s\n", cb_strerror(rc));
    else {
        printf("%s\n", one);
        fflush(stdout);
        fprintf(stderr, "cbase: account %s reset: the one-time password above signs in once and asks for a new password; "
                        "its sessions, passkeys and recovery codes are gone\n", id);
        OPENSSL_cleanse(one, sizeof one);
    }
    cb_store_close(s);
    cb_boot_release_instance();
    return rc == CB_OK ? 0 : 1;
}

int cb_signup_cli(const cb_provider *prov, const cb_app *app, int argc, char **argv) {
    return strcmp(argv[1], "invite") == 0 ? invite(prov, app, argc, argv) : reset_user(prov, app, argc, argv);
}
