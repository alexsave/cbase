// config.h - everything cbase reads from its environment, read once at start.
//
// Production sets these as the Lambda function's environment, from the
// CloudFormation parameters (providers/aws/ops/cbase.yaml); `cbase serve` reads the shell's.
// Every one has a development default except the secrets, whose absence is
// logged loudly (see each field). The AWS_* variables Lambda itself sets
// (credentials, region) are read by src/aws, not here.
#ifndef CB_CONFIG_H
#define CB_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "net/trusted_proxy.h"

#define CB_CONFIG_LIMITS 10   // the settable rate limits (rate_limits.h, all but the admin one)
extern const char *const cb_config_limit_names[CB_CONFIG_LIMITS];

// The saturation knob's two values that are not a CPU (cb_config.loop_cpu and bg_cpu).
#define CB_CPU_OFF  (-1)   // not pinned
#define CB_CPU_AUTO (-2)   // serve picks the CPU at start (cb_affinity_pick)

// Where serve listens when CBASE_LISTEN is unset: the one default, which `make serve` (cbase.mk,
// tools/serve.sh) leaves to the binary. Port 8642 because the common dev servers' defaults (3000
// React and Rails, 5173 Vite, 8000 and 8080, 4200, 5000, ...) are taken, and /etc/services
// assigns it nothing.
#define CB_LISTEN_DEFAULT "127.0.0.1:8642"

typedef struct cb_config {
    // CBASE_LISTEN, "host:port", default CB_LISTEN_DEFAULT: the one setting for where serve
    // listens (there is no PORT). Port 0 asks the OS for a free one, which the startup line
    // on stdout names (ingress_process.h).
    char listen_host[64];
    int  listen_port;
    // CBASE_STORE: "sqlite" or "dynamo". Default: sqlite under serve, dynamo
    // under Lambda (boot.c decides when this is empty).
    char store[16];
    // CBASE_DB, the SQLite file (store sqlite), default ./cbase.sqlite.
    char db_path[1024];
    // CBASE_TABLE, the DynamoDB table (store dynamo), default "cbase".
    char table[256];
    // CBASE_IOT_ENDPOINT, the account's AWS IoT Core data endpoint, a host
    // name ("<prefix>-ats.iot.<region>.amazonaws.com"): every push is also
    // published there over MQTT (realtime/rt_iot.h). Lambda only; empty means
    // no IoT transport.
    char iot_endpoint[256];
    // CBASE_CF_DISTRIBUTION, the CloudFront distribution in front of the API
    // (its id, E...): the one the edge cache's invalidations go to (app/edge.h).
    // Empty: nothing is invalidated (serve, tests, a first deploy).
    char cf_distribution[64];
    // CBASE_JWT_SECRET: HS256 key for access tokens. Unset: a random one per
    // process (logged as a warning: every session dies at restart).
    char jwt_secret[512];
    bool jwt_secret_generated;
    // CBASE_ADMIN_TOKEN: Bearer token for /admin/api/*, at least 32
    // characters. Unset: the console is refused.
    char admin_token[256];
    // CBASE_SECRETS_SSM: an SSM Parameter Store prefix ("/cbase/") the JWT
    // secret and the admin token above are read from when a Lambda container starts
    // (aws/ssm.h), so they are not in the function's environment. Empty: the
    // environment's.
    char secrets_ssm[256];
    // CBASE_ORIGIN_SECRET: the value CloudFront adds to every request it sends
    // on, as the header X-Cbase-Origin (providers/aws/ops/cbase.yaml). Set: an HTTP request
    // or an MQTT CONNECT (realtime/rt_iot.c) without it is refused before
    // anything else runs, so the Function URL and IoT Core's own hostname
    // cannot be used to walk around the edge (and around the viewer address
    // the edge vouches for). Unset (serve, tests): nothing is checked. At
    // least 32 characters when set.
    char origin_secret[128];
    // CBASE_ALLOWED_ORIGINS: a comma list of origins the deployment allows beside the app's own
    // (cbase/app.h cors_origins), echoed in Access-Control-Allow-Origin: a staging page, a
    // developer's localhost. Default empty: the app's list alone. "*" is any origin (net/router.h
    // CORS), refused at boot when the app asks for credentials.
    char allowed_origins[1024];
    // CBASE_PUBLIC_URL: the URL clients use (https://api.example.com), for
    // logs and the admin console. Default http://<listen>.
    char public_url[512];
    // CBASE_PUBLIC_URL was given (not defaulted from CBASE_LISTEN): `cbase
    // serve` outside dev mode refuses to start without it, because it is the
    // JWT issuer (auth.c) and http://0.0.0.0:8080 is no one's address.
    bool public_url_given;
    // The origin of CBASE_PUBLIC_URL (cb_config_url_origin): its scheme, host and port as a browser
    // sends them in Origin, so https://h.example:443/prefix gives https://h.example. A page this
    // deployment serves is on it, so it is always allowed (cb_config_origin_allowed). Set once, by
    // cb_config_load after the app's own settings (cb_config_public_origin_set); empty when the
    // public URL is not an http(s) URL with a host.
    char public_origin[300];
    // CBASE_DEV=1: the explicit development and test mode of `cbase serve`.
    // Only here may the JWT secret be a random one per process and the public
    // URL be defaulted from the listen address. Production gives both.
    bool dev;
    // CBASE_TRUSTED_PROXIES: a comma list of IPv4 and IPv6 addresses and CIDRs ("10.0.0.0/8,
    // 2001:db8::/32,192.0.2.1"), the reverse proxies in front of `cbase serve` that the operator
    // runs. A request whose socket peer is in the list has its Forwarded (RFC 7239 for=) or
    // X-Forwarded-For header read for the viewer's address (rate_limits.h cb_viewer_key), taking the
    // right-most entry that is not itself in the list; a header from any other peer is ignored, since
    // a client can write anything there. Default empty: no forwarded header is ever believed. At most
    // CB_PROXY_MAX entries; a bad entry refuses the configuration with a sentence naming it.
    // The text is kept for display and the parsed list is what cb_viewer_key matches.
    char          trusted_proxies_text[512];
    cb_proxy_list trusted_proxies;
    // THE OAUTH AUTHORIZATION SERVER (cbase/app.h oauth_server; docs/history/OAUTH_PLAN.md). Read and
    // checked now, used by the endpoints when they are registered:
    //   CBASE_OAUTH_RESOURCE_PATH  default "/mcp": the protected resource's path on this host. Starts
    //                              with "/", no query or fragment, at most 128 bytes
    //   CBASE_OAUTH_REDIRECT_ALLOW comma list of the redirect URI prefixes a client may register,
    //                              default "https://claude.ai/api/mcp/auth_callback,
    //                              https://claude.com/api/mcp/auth_callback,http://localhost,
    //                              http://127.0.0.1" (no blanks); at most 1024 bytes
    //   CBASE_OAUTH_SCOPES         space-separated scopes the server grants, default "mcp"
    //   CBASE_OAUTH_ALLOW_SIGNUP   0 or 1, default 0: the login page may create an account
    //   CBASE_OAUTH_CODE_TTL_S     default 60, 10..600: an authorization code's life in seconds
    //   CBASE_OAUTH_REGISTER_BURST default 20, 1..10000: client registrations per address an hour
    //   CBASE_OAUTH_PASSKEYS       0 or 1, default 0: the login page offers passkeys beside the password
    //                              (docs/OAUTH.md, "Passkeys"); off, the pages and routes are as they were
    char oauth_resource_path[132];
    char oauth_redirect_allow[1028];
    char oauth_scopes[256];
    bool oauth_allow_signup;
    int  oauth_code_ttl_s;
    int  oauth_register_burst;
    bool oauth_passkeys;
    // SIGN-UP AND RECOVERY (docs/OAUTH.md "Invites, the account cap, recovery codes and the operator's reset").
    // Each is off by default, and each may be set by the app (cbase/app.h signup_invites, max_accounts,
    // recovery_codes), the variable winning when it is given. On a store without the entries (store.h, the
    // item layout) a setting that is on refuses the start, with a sentence (auth.c cb_auth_features_check).
    //   CBASE_SIGNUP_INVITES 0 or 1: a new account needs an invite the operator made (POST /admin/api/invites,
    //                        `cbase invite`), on the login page and on POST /v1/auth/signup; Sign in with
    //                        Apple makes no new account
    //   CBASE_MAX_ACCOUNTS   0 (no cap) to 1000000000: no account is made past this many
    //   CBASE_RECOVERY_CODES 0 or 1: a new account is given CB_RECOVERY_CODES one-time recovery codes, shown once
    bool    signup_invites;
    int64_t max_accounts;
    bool    recovery_codes;
    // Tunables, each CBASE_<NAME> with these defaults:
    int  req_workers;     // CBASE_REQ_WORKERS 1, or the app's (cbase/app.h req_workers): serve's request pool (config.c THE THREADS)
    int  job_workers;     // CBASE_JOB_WORKERS 1: serve's job pool (an app's jobs, cbase/app.h cb_job)
    int  slow_workers;    // CBASE_SLOW_WORKERS 4, or the app's (cbase/app.h slow_workers): serve's slow pool
                          // (net/router.h CB_ROUTE_SLOW), started only when a route is slow
    int  slow_queue;      // CBASE_SLOW_QUEUE 0, or the app's (cbase/app.h slow_queue): slow requests that
                          // may wait for a slow worker; one past it is refused at once (cbase/app.h slow_full)
    // THE SATURATION KNOB (util/affinity.h): CBASE_LOOP_CPU, the CPU serve's loop is pinned to, and
    // CBASE_BG_CPU, the CPU every other serve thread is pinned to. Each is a CPU number, `off`
    // (CB_CPU_OFF) or unset. Both unset is CB_CPU_AUTO in both: serve picks the two lowest CPUs it
    // may use when it starts, and pins nothing where it has fewer than two or cannot pin. Either one
    // given takes the knob by hand, and the other, if unset, is then CB_CPU_OFF.
    int  loop_cpu;
    int  bg_cpu;
    long max_body;        // CBASE_MAX_BODY 1048576: request body bytes, for a route without its own (router.h max_body)
    int  jwt_ttl_s;       // CBASE_JWT_TTL 3600: access token lifetime
    int  admin_fail_limit;// CBASE_ADMIN_FAIL_LIMIT 10: wrong console tokens per address an hour (rate_limits.h)
    int  log_level;       // CBASE_LOG_LEVEL info, or the app's (cbase/app.h log_level): debug|info|warn|error
    // CBASE_CLOCK_SPEEDUP 1 (1..100): every timer of the platform's (a schedule's
    // period under serve, cb_config_scaled_ms) and of an app's that asks it,
    // divided by this. For the smoke tests, so what waits minutes plays out in
    // seconds with every ratio between the timers kept. `cbase serve` only:
    // cb_boot refuses any other value under a provider without a test clock
    // (Lambda), so a stray variable cannot make production hurry.
    int  clock_speedup;
    // Serve's connection limits (net/server.h): CBASE_MAX_CONNS 16384 open
    // connections (a new one past it is refused, and logged; serve clamps it to the fd limit less 64), CBASE_LISTEN_BACKLOG 512.
    int  max_conns;
    int  listen_backlog;
    // Inline dispatch (net/server.h): a CB_ROUTE_INLINE request runs on the loop
    // thread when the loop pass has inline time left; a run longer than this many microseconds of the loop thread's CPU
    // (or its route's own budget) is over budget, and three of them within a second switch inline off for 5 s for
    // every route whose home is not the loop (router.h CB_ROUTE_HOME).
    // CBASE_INLINE_BUDGET_US, default 2000; 0 turns inline dispatch off.
    int  inline_budget_us;
    // CBASE_IO_URING=1: the network loop waits on io_uring and hands a pass's sends to the kernel in
    // the same system call (net/loop.h), where Linux allows it; elsewhere, or where the kernel or a
    // seccomp filter refuses it, epoll as before (said in the log). Default 0: epoll.
    bool io_uring;
    // CBASE_CAST_DELTA, default 1: the app casts a commit that only moved as a
    // delta (the moves, the viewer's own draws and a board check, about a fifth of
    // the bytes) for a client kernel that rebuilds it into the board cast. 0 casts
    // every commit as the board cast, the switch back if a deployed client ever
    // cannot read deltas; a page with an older kernel refetches at each move until
    // it reloads.
    bool cast_delta;
    // The bursts of the rate limits (rate_limits.h), per window, indexed by
    // cb_limit_kind (0 = the rule's own default). Set by CBASE_LIMIT_<KIND>:
    // SIGNIN_IP 20/5min, SIGNIN_NAME 10/5min, SIGNUP_IP 5/h, SIGNUP_ALL 60/h,
    // REFRESH_IP 60/5min, PASSWORD_USER 5/h, CREATE_USER 20/10min,
    // CHAT_USER 30/min, BUMP_USER 30/min, ID_MISS_IP 30/5min. The admin one is
    // CBASE_ADMIN_FAIL_LIMIT above.
    int  limit_burst[CB_CONFIG_LIMITS];
    // SIGN IN WITH APPLE (auth/oidc.h; docs/AUTH_APPLE.md is the checklist). Off unless
    // CBASE_APPLE_CLIENT_IDS names at least one client.
    //   CBASE_APPLE_CLIENT_IDS    comma list of the audiences an identity token may carry: the iOS
    //                             app's bundle id, the web's Services ID
    //   CBASE_APPLE_TEAM_ID       the developer team (10 characters): the client secret's issuer
    //   CBASE_APPLE_KEY_ID        the Sign in with Apple key's id (10 characters)
    //   CBASE_APPLE_PRIVATE_KEY   that key, the .p8 file's PEM text ("\n" may stand for each line
    //                             break) (secret). With the two above it turns on the code exchange
    //                             and revocation; without them, sign-in verifies tokens only
    //   CBASE_APPLE_REDIRECT_URI  the web flow's return URL, which the code exchange repeats
    //   CBASE_APPLE_ISSUER        https://appleid.apple.com: the tokens' "iss" and the host of
    //                             /auth/keys, /auth/token and /auth/revoke (a test's stand-in names its own)
    char apple_client_ids[512];
    char apple_team_id[16];
    char apple_key_id[16];
    char apple_private_key[2048];
    char apple_redirect_uri[512];
    char apple_issuer[256];
    // USER UPLOADS (media.h cb_media_post): the object store folder a client may post one file into
    // with a form the server signs. All three or none (none: no uploads, cb_media_post answers
    // CB_E_STATE); a bucket also needs a linked backend that can sign a form, or boot refuses.
    //   CBASE_MEDIA_BUCKET  the bucket
    //   CBASE_MEDIA_REGION  the bucket's region
    //   CBASE_MEDIA_PREFIX  the keys' folder: starts with "_media/" and ends with "/m/"
    //                       (the deploy tool's CBASE_MEDIA serves "/m/*" from <_media/app>/m/)
    char media_bucket[64];
    char media_region[32];
    char media_prefix[128];
} cb_config;

// Reads the environment into cfg. CB_OK, or CB_E_INVALID with a sentence in err.
int cb_config_from_env(cb_config *cfg, char *err, size_t cap);
// CBASE_ENV_FILE's lines into the environment, where it does not already hold them (env_file.h),
// then cb_config_from_env, the app's defaults under the environment (cbase/app.h "serve's
// defaults") and the app's own settings over it all (cbase/app.h config): what each main runs.
// CB_OK, or CB_E_INVALID with a sentence in err.
struct cb_app;
int cb_config_load(cb_config *cfg, const struct cb_app *app, char *err, size_t cap);

// Every setting as NAME and value, secrets replaced by "(set)" or "(unset)",
// for the startup log and the admin console's Config panel.
typedef void (*cb_config_fn)(const char *name, const char *value, bool secret, void *ud);
void cb_config_each(const cb_config *cfg, cb_config_fn fn, void *ud);

// The secrets as they must be to serve, once every source has been read
// (the environment, then SSM under Lambda): the JWT secret must have been
// given (a random one per process would sign users out at every restart),
// on the one-shot platform always and under serve unless CBASE_DEV=1; and every secret that is set must be at least 32 characters.
// CB_OK, or CB_E_INVALID with a sentence in err.
int cb_config_check_secrets(const cb_config *cfg, bool lambda, char *err, size_t cap);

// What `cbase serve` must have before it listens: cb_config_check_secrets
// (the JWT secret given unless CBASE_DEV=1) and, outside dev mode, an explicit
// CBASE_PUBLIC_URL that does not name 0.0.0.0. CB_OK, or CB_E_INVALID with a
// sentence in err.
//
// A STORELESS app (cbase/app.h storeless) has no accounts, so nothing signs or verifies a token:
// its JWT secret need not be given (one that is, is not used; boot says so), and nor need the
// public URL, the token issuer, whose one other reader is the console's overview, which then shows
// the default. Every other rule stands: a secret that is set is still held to its length, a public
// URL that is given still may not name the wildcard address, and the CPU knob's rule is unchanged.
int cb_config_check_serve(const cb_config *cfg, bool storeless, char *err, size_t cap);

// The rule for an OAuth issuer outside dev mode (the MCP spec wants every authorization server endpoint on HTTPS):
// `https://` in lowercase, then a non-empty host with an optional :port and an optional path of segments written with
// letters, digits and - . _ ~ ("https://host/openloops": the prefix a proxy strips, docs/OAUTH.md "Behind a path
// prefix"), and nothing after it (no userinfo, trailing slash, query or fragment, empty or dot segment).
// The one place the rule lives; boot applies it when the app sets oauth_server.
bool cb_config_issuer_url_ok(const char *url);

// A timer of the platform's own (a schedule's period under serve) as this
// process runs it: divided by CBASE_CLOCK_SPEEDUP, rounded up so never 0.
int64_t cb_config_scaled_ms(const cb_config *cfg, int64_t ms);

// The header CloudFront adds (CBASE_ORIGIN_SECRET above).
#define CB_ORIGIN_HEADER "X-Cbase-Origin"
// The header CloudFront puts the viewer's "ip:port" in (net/viewer_addr.h).
#define CB_VIEWER_HEADER "CloudFront-Viewer-Address"
// Did the request come through the edge? True when no secret is configured;
// else only for `value` equal to it (constant time). NULL is a missing header.
bool cb_config_origin_proven(const cb_config *cfg, const char *value);

// Does the deployment allow `origin`: CBASE_ALLOWED_ORIGINS lists it exactly, or it is the public
// URL's own origin (public_origin, the default port written or not, scheme and host in any case)?
// Never true for "*" itself. The one owner of the deployment's side of every Origin check: the
// router's CORS answers, its preflights and a socket's upgrade (net/router.h), and MCP's origin
// rule through the upgrade's (mcp/mcp.c), all read it.
bool cb_config_origin_allowed(const cb_config *cfg, const char *origin);
// The origin of an http(s) URL as a browser serializes one for Origin: the scheme and host in
// lowercase, ":port" unless it is the scheme's default (80, 443), and no path, query or slash.
// false (out empty) for anything else: another scheme, an empty host, userinfo, a bad port, a byte
// outside printable ASCII, a quote, backslash, "?" or "#" in the authority, or no room in cap.
bool cb_config_url_origin(const char *url, char *out, size_t cap);
// cfg->public_origin from cfg->public_url. cb_config_load runs it last; a configuration built by
// hand (a test) runs it after setting public_url.
void cb_config_public_origin_set(cb_config *cfg);
// Does CBASE_ALLOWED_ORIGINS list "*" (any origin)?
bool cb_config_origin_any(const cb_config *cfg);

#endif
