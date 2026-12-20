// signup_cli.h - the operator's sign-up subcommands of the process binary (ingress_process.c), for an operator at the
// server's shell without the console's token (docs/OAUTH.md "Invites, the account cap, recovery codes and the
// operator's reset"):
//
//   cbase invite [n]            n (1 to 100, default 1) new sign-up invites, one a line on stdout, each good once for
//                               14 days. Safe beside a running serve: an invite is one row that serve reads when a
//                               sign-up uses it.
//   cbase reset-user <name|id>  the operator's reset of one account (auth.h cb_auth_store_reset): its one-time password
//                               on stdout; every session ended, every passkey and recovery code deleted. Refused while
//                               a serve holds the database, since serve keeps live sessions in memory that a write
//                               from another process would not end: stop serve first, or use POST
//                               /admin/api/users/reset on the running one.
//
// Configuration as serve's (CBASE_* variables, the app's defaults). What is shown is shown once: the store keeps
// only hashes, and no log line holds a code or a password. Exit 0, 2 for a wrong command line or setting, 1 for a
// refusal, each with one line on stderr that says why.
#ifndef CB_SIGNUP_CLI_H
#define CB_SIGNUP_CLI_H

#include <stdbool.h>

struct cb_provider;
struct cb_app;

// Whether argv names one of these subcommands.
bool cb_signup_cli_is(int argc, char **argv);
// Runs it: the process's exit status.
int  cb_signup_cli(const struct cb_provider *prov, const struct cb_app *app, int argc, char **argv);

#endif
