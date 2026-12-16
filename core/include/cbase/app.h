// cbase/app.h - what a product hands the platform: ONE const struct, mostly
// data (docs/PLATFORM.md section 2). The product is chosen at link time, as
// the provider is: it defines cb_main_app, which each provider's main serves
// (ctx->app) and every store opened in the process carries (cb_app store);
// boot runs its self-test and registers its routes after the platform's own
// (/health, /admin, the provider's).
//
// It grows stage by stage (docs/history/PLATFORM_SPLIT.md 8.6): jobs and schedules, topic
// families, cached paths, collections and admin panels join it as the code
// that knows them moves behind the platform.
#ifndef CB_APP_H
#define CB_APP_H

#include "net/router.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct cb_user;         // auth/auth.h
struct cb_mcp_tool;     // mcp/mcp.h
struct cb_mcp_result;

// One module's routes: a table of n of them (router.h cb_route), registered
// in order. Every route the app declares is added to the one router; one that
// shadows a platform route (the same method and pattern) is CB_E_CONFLICT.
typedef struct {
    const cb_route *routes;
    int             n;
} cb_route_list;

// A JOB: work started by name with a key (jobs.h cb_job_start), run where
// the provider runs it (a pool thread, a fresh Lambda invocation). run
// answers CB_OK, CB_E_NOT_FOUND when there is nothing to do for the key (a
// retry cannot help, so it is not a failure), or another CB_E_*.
typedef struct {
    const char *name;   // [a-z0-9_], at most CB_JOB_NAME_MAX: "greet"
    int (*run)(cb_ctx *ctx, const char *key);
} cb_job;

// A SCHEDULE: work run every `every_ms` (EventBridge Scheduler under AWS,
// whose literal input is the name; a loop timer under serve). run answers
// >= 0 when it ran.
typedef struct {
    const char *name;      // [a-z0-9_], at most CB_JOB_NAME_MAX: "scan"
    int64_t     every_ms;  // serve's period (divided by CBASE_CLOCK_SPEEDUP); AWS's is the template's
    int (*run)(cb_ctx *ctx, int64_t now_ms);
    bool        serve_once; // serve runs it once, every_ms after start, and never again
} cb_schedule;

// A TOPIC FAMILY: a set of push topics (realtime.h), as a pattern over
// {user} and {doc}. It must start "u/{user}/" (the user's own: only that
// user may subscribe) or "s/" (anyone signed in), the stream's one policy
// (stream_mqtt.h); boot checks it (cb_rt_families_check).
//
// ANONYMOUS, default off, is a room family's ("s/") alone: its rooms may also be heard by a
// socket that never signed in (under serve, GET /ws/public: an empty HELLO, then SUB of rooms
// and PING, and nothing else; rt_local.c). Because the hub knows a room by its doc alone, an app
// that declares one anonymous family must declare every room family anonymous, or boot refuses
// (cb_rt_families_check); a user's own family never is. A transport whose broker authorizes every
// connection by its token admits no anonymous one, so there an anonymous family is heard by the
// signed-in alone.
typedef struct {
    const char *name;      // for the logs: "views"
    const char *pattern;   // "u/{user}/v", "s/{doc}"
    bool        anonymous; // anyone may hear its rooms, signed in or not
} cb_topic_family;

// An ADMIN PANEL's call: /admin/api/<name>, behind the console's token
// (admin/admin.h), answered through admin.h's helpers and core_json.h's
// admin shapes.
typedef struct {
    const char *method;
    const char *name;   // the path after /admin/api/
    cb_handler  fn;
} cb_admin_call;

// An ADMIN PANEL: a page of the console the app declares, drawn by the console from data alone.
// Its list is the app's admin call `name` (GET /admin/api/<name>), whose answer holds the rows in
// the array `list`; a row opens the call `detail` (GET /admin/api/<detail>?id=<the row's id>), when
// there is one. A text filter, when the list call takes one, is its query parameter `query`; a list
// that pages names its cursor field `next` (the next call sends it back as cursor=).
typedef struct {
    const char *name;    // the nav id and the list call: "items"
    const char *title;   // "Items"
    const char *blurb;   // a sentence under the title, or NULL
    const char *list;    // the answer's array of rows: "items"
    const char *query;   // the list call's filter parameter, or NULL
    const char *next;    // the answer's cursor field, or NULL (one page)
    const char *detail;  // the call a row opens, or NULL
} cb_admin_panel;

// An APP-DECLARED RATE LIMIT: a token bucket per key (rate_limits.h): `burst` takes at once, refilled
// evenly over `window_ms`. The app keeps an enum beside its table (as for metrics) and takes by index:
// cb_app_limit_take(ctx, L_WRITES, user_id, &retry_s). The platform owns the buckets, the clock and
// the 429; boot refuses a table whose entry has a name that is empty, longer than 32 characters, outside
// [a-z0-9_] or already used, a burst below 1, a window outside 1000..86400000 ms, or more than
// CB_APP_LIMITS_MAX entries. The numbers are the product's own: no setting overrides them.
typedef struct {
    const char *name;        // "writes": 1..32 of [a-z0-9_], unique in its table (the logs name it)
    int         burst;       // >= 1
    int64_t     window_ms;   // 1000 .. 86400000
} cb_app_limit;

#define CB_APP_LIMITS_MAX 16

// A RESPONSE HEADER the app adds to its answers (cb_app.headers): a fixed name and value, both static text.
typedef struct {
    const char *name;    // "X-Content-Type-Options"
    const char *value;   // "nosniff"
} cb_app_header;

// THE LOOK of the platform's own pages for this product: the OAuth server's sign-in, allow and error pages and
// cb_page_notice (core/src/oauth/oauth_pages.h, docs/OAUTH.md "A product's own look"). The layout, the forms and every
// security property are the platform's; the product gives its name, its mark, its colors and what its tools do, as data.
// Text goes through the page's one escape. Boot checks the whole struct (cb_oauth_look_check) and refuses a bad one.
typedef struct {
    const char *label;   // 1 to 9 characters: "Sees"
    const char *text;    // plain words: "All your events and tasks"
} cb_oauth_look_row;

// One set of colors, each "#rrggbb", for the one scheme the product draws in.
typedef struct {
    bool        dark;        // the browser's own parts (scrollbar, autofill) are drawn dark
    const char *bg;          // the page
    const char *field;       // a text field
    const char *text;
    const char *muted;       // labels and the second line of a row
    const char *line;        // the rule between rows
    const char *edge;        // the border of a field and of a button that is not the main one
    const char *button;      // the main button, and the ring of the keyboard's focus
    const char *on_button;   // the text on it
    const char *error;
} cb_oauth_look_colors;

typedef struct cb_oauth_look {
    const char *name;                     // the product's name in the pages' sentences and titles (required)
    // The product's mark: an image the product serves itself, by its path under CBASE_PUBLIC_URL ("/brand/mark.svg": a '/',
    // then letters, digits and - . _ ~ /). The pages load it by address and their policy gains img-src 'self' and nothing
    // else. An image takes no color from the page, so the file carries its own ink. mark_w and mark_h are its proportions;
    // the sign-in page draws it 110 px tall and every other page 64. NULL: the name, in text.
    const char *mark;
    int         mark_w, mark_h;
    const cb_oauth_look_row *does;        // what the scope "mcp" lets an application do, a row each (NULL: one neutral row)
    int         n_does;                   // at most 8
    const char *font;                     // a CSS font-family list of fonts the person has (NULL: the system's)
    int         font_px;                  // the text's size, 11 to 20 (0: 16)
    int         radius_px;                // the corners of fields and buttons, 0 to 20
    const cb_oauth_look_colors *colors;   // NULL: neutral ones, light or dark by the person's setting
} cb_oauth_look;

struct cb_app {
    const char          *name;            // "example": the log tag, later the stack and the key namespace
    const cb_route_list *const *routes;   // n_route_lists of them
    int                  n_route_lists;
    // THE PLATFORM'S ROUTES, each the app's to declare and each off by default: an app's port carries
    // its own routes and only the platform routes it names here. Off, the route is not registered at
    // all, so a request to it is the app's own 404 (or the app's own route, when it has that path).
    // HEALTH_ROUTE: GET /health, liveness (a load balancer's, a deploy check's, a watchdog's).
    // READY_ROUTE: GET /ready, readiness (the store answers a point read).
    // ADMIN_ROUTES: the console, GET /admin and /admin/api/*, which still answer only once
    // CBASE_ADMIN_TOKEN is set (admin/admin.h). Off, nothing of the console is registered whatever
    // the token, and the app's admin_calls and admin_panels are never served.
    // AUTH_ROUTES: the account routes, POST /v1/auth/oidc, signup, signin, refresh, signout and
    // password (auth/auth_http.h). Accounts live in the platform's store, so a storeless app that
    // declares them is refused at boot, with a sentence. POST /v1/auth/oidc is a CB_ROUTE_SLOW
    // route (it waits on the identity provider), so declaring the account routes also starts the
    // slow pool, which an app sizes with slow_workers and slow_queue below.
    // OAUTH_SERVER: the OAuth authorization server (docs/history/OAUTH_PLAN.md; the CBASE_OAUTH_*
    // settings, config.h): its accounts are the store's too, so a storeless app that declares it is
    // refused at boot, and so is any run outside CBASE_DEV=1 without CBASE_PUBLIC_URL, the issuer
    // the metadata names.
    bool                 health_route;
    bool                 ready_route;
    bool                 admin_routes;
    bool                 auth_routes;
    bool                 oauth_server;
    // The look of the OAuth server's pages (above). NULL: neutral pages that name no product.
    const cb_oauth_look *oauth_look;
    // Runs once at boot, before anything is served: CB_OK, or a CB_E_* with
    // a sentence in err, and the process must not serve. NULL: none.
    int (*selftest)(char *err, size_t cap);
    // The app's own settings, read once the platform's are (config.h cb_config_load): its own
    // knobs, kept where it keeps them, and any platform setting it names its own way (it may set
    // cfg's fields). CB_OK, or CB_E_INVALID with a sentence in err, and the process does not start.
    // NULL: none.
    int (*config)(struct cb_config *cfg, char *err, size_t cap);
    const cb_job        *jobs;
    int                  n_jobs;
    const cb_schedule   *schedules;
    int                  n_schedules;
    const cb_topic_family *const *topics;   // what the app publishes to (realtime.h)
    int                  n_topics;
    // The public reads an edge may cache, whose answers the app marks stale
    // (app/edge.h): bit i of a mark is cached_paths[i]. At most CB_EDGE_MAX.
    const char *const   *cached_paths;
    int                  n_cached_paths;
    // Its rows and its part of an account, on every store (store/store.h).
    const struct cb_store_app *store;
    // STORELESS: the app keeps its data itself (its own database files, opened in serve_open) and
    // needs no platform store. Boot then opens none: no store, no schema, no database file and no
    // instance lock beside one. What lives in the platform's store is off: accounts, the console's
    // store views (503), /ready says store=none. An app that is storeless and still asks for one of
    // those (store rows, the auth routes, an account domain, delete_account) is refused at
    // boot, with a sentence, as is CBASE_STORE or Sign in with Apple configured for it. Serve wants
    // neither CBASE_JWT_SECRET nor CBASE_PUBLIC_URL for it (config.h cb_config_check_serve). false (the
    // default): the provider's store is opened, as for every app before this field.
    bool                 storeless;
    // ONE ACCOUNT: the product serves one person: once an account exists, every way of making another
    // is refused. The store's account creation is the rule's one owner (store.h user_create): it decides
    // atomically with the insert, so two sign-ups racing on an empty store make exactly one account.
    // Each path answers that refusal its own way: POST /v1/auth/signup 403 CBW_ACCOUNT_E_CLOSED, the
    // OAuth login page "Sign-up is closed" (and no sign-up offered while the account exists), Sign in
    // with Apple CBW_ACCOUNT_E_CLOSED for an identity no account has (the linked one still signs in).
    // The product's, never the deploy's: no setting turns it off. false (the default): any number.
    bool                 one_account;
    // SIGN-UP AND RECOVERY (docs/OAUTH.md "Invites, the account cap, recovery codes and the operator's
    // reset"): the product's defaults for CBASE_SIGNUP_INVITES, CBASE_MAX_ACCOUNTS and CBASE_RECOVERY_CODES
    // (config.h), each overridden by its variable when that is given. signup_invites: a new account needs an
    // invite the operator made. max_accounts: no account past this many (0: no cap). recovery_codes: a new
    // account is given one-time recovery codes, shown once, and the login page and POST /v1/auth/recover take
    // them. false and 0 (the defaults): as before these fields.
    bool                 signup_invites;
    int                  max_accounts;
    bool                 recovery_codes;
    // Delete-account (docs/PLATFORM.md 2.5): the one implementation, which
    // the console's users/delete runs. CB_OK; a refusal's kernel code and
    // detail in *code and *detail. NULL: accounts are not deleted.
    int (*delete_account)(cb_ctx *ctx, const char *user_id, int *code, int *detail);
    // The console: the app's admin calls after the platform's, the panels the console draws
    // from them, and the overview's one counter line (admin_count: >= 0, or < 0 when the store
    // could not say; admin_count_label its tile's label).
    const cb_admin_call *admin_calls;
    int                  n_admin_calls;
    const cb_admin_panel *admin_panels;
    int                  n_admin_panels;
    int (*admin_count)(cb_ctx *ctx, int64_t now_ms);
    const char          *admin_count_label;
    // Under a provider that is the one process on its store (CB_PROV_ONE_PROCESS):
    // called once the store is open and before anything is served (a product recovers
    // a write-behind journal here), and once nothing runs any more, before the store
    // closes. A storeless app's are called at the same two points (it opens its own
    // database here). NULL: none.
    int (*serve_open)(cb_ctx *ctx, char *err, size_t cap);
    void (*serve_close)(cb_ctx *ctx);
    // What the app counts (metrics.h): one row per metric, by name and kind; the platform keeps
    // them and serves GET /metrics, behind the console's token (CBASE_ADMIN_TOKEN, as /admin/api/*).
    // NULL / 0: none, and no such route.
    const struct cb_metric_def_s *metrics;
    int                  n_metrics;
    // The rate limits the app declares (cb_app_limit above, rate_limits.h): the table must outlive the
    // process (a static one). NULL / 0: none.
    const cb_app_limit  *limits;
    int                  n_limits;
    // The domain of the account emails a username derives (auth/auth_http.h, "A name is an
    // account"): hex(SHA-256(name))[:16] "@" it. Fixed for the life of the app's store, since every
    // account is found by it. NULL: no accounts by name (the name routes answer 503).
    const char          *account_domain;
    // CORS (net/router.h): the web origins whose pages may call this app from a browser, each
    // exactly as a browser sends it in Origin ("https://app.example.com", "http://localhost:5173":
    // scheme, host and any port, no path, no trailing slash). The platform answers a cross-origin
    // request with Access-Control-* headers only when its Origin is listed here or in the
    // deployment's CBASE_ALLOWED_ORIGINS (config.h), or is CBASE_PUBLIC_URL's own origin (a page the
    // deployment serves, under any path prefix); every other origin gets none, and its
    // preflight is refused (403). NULL / 0: no origin, the default: a page on another site cannot
    // read the app's answers, which matters most for a server on the user's own machine.
    // "*" is any origin, answered "Access-Control-Allow-Origin: *": for an API with no cookies
    // whose every caller sends its own bearer token. Boot checks the list (cb_router_cors_check).
    const char *const   *cors_origins;
    int                  n_cors_origins;
    // The listed origins may send credentials (cookies, HTTP auth): their answers also say
    // Access-Control-Allow-Credentials: true. Boot refuses it beside "*" anywhere, since a browser
    // never sends credentials to "*" and an echo of every origin with credentials is no CORS at all.
    bool                 cors_credentials;
    // Headers the platform adds to every answer of the app (cb_handle, and the refusal of a full slow
    // queue), after the handler and CORS: the security headers of the app. A header the handler already
    // wrote (the OAuth pages' own policy, a page's own) is left as it is, and is not written twice. A
    // socket upgrade (101) gets none. The table must outlive the process (a static one). NULL / 0: none.
    const cb_app_header *headers;
    int                  n_headers;
    // Strict-Transport-Security max-age, in seconds, for every answer when CBASE_PUBLIC_URL (its origin,
    // config.h public_origin) is https; none when it is http, so a server on a developer's machine never
    // teaches a browser to refuse http. 0: no such header. No includeSubDomains, no preload.
    int                  hsts_max_age;

    // ---- serve's defaults, the app's to set (config.h cb_config_load) ----
    // Each is the default the app ships with: its CBASE_* variable, when set, still wins, and 0 or
    // NULL leaves cbase's own default. Boot refuses a value out of range, with a sentence.
    //
    // REQ_WORKERS: serve's request pool, the threads every CB_ROUTE_POOL handler runs on (config.c
    // THE THREADS), 1..256. An app whose handlers wait (a remote call that holds its thread for
    // seconds) sets as many as it wants waiting at once. 0: cbase's 1. CBASE_REQ_WORKERS overrides.
    int                  req_workers;
    // SLOW_WORKERS: serve's slow pool, the threads every CB_ROUTE_SLOW handler runs on (net/router.h),
    // apart from the request pool, 1..256; started only when some route is slow. An app sets as many
    // as it lets hold a remote call at once. 0: cbase's 4. CBASE_SLOW_WORKERS overrides.
    int                  slow_workers;
    // SLOW_QUEUE: how many slow requests may wait for a slow worker once every one is busy,
    // 0..4096. One that finds the queue full too is answered at once by slow_full, never queued.
    // 0: cbase's 0, no queue (a slow request starts at once or is refused at once). CBASE_SLOW_QUEUE
    // overrides.
    int                  slow_queue;
    // SLOW_FULL: the answer to a slow request refused so, written into res as a handler writes one.
    // It runs on serve's loop thread and must not block (no store, no lock another thread holds);
    // the host and origin checks have passed, and CORS is added after it. A socket's REQ gets its
    // status and body. NULL: 503 "server busy" (text/plain) with Retry-After: 5.
    cb_handler           slow_full;
    // LOG_LEVEL: the least level the log keeps, "debug", "info", "warn" or "error". NULL: cbase's
    // "info". CBASE_LOG_LEVEL overrides. The startup line on stdout ("cbase: listening ...") is not
    // the log's and is printed at every level.
    const char          *log_level;

    // ---- answering with files (net/files.h) ----
    // The app's content types, by extension, before the platform's own table (cb_mime_type):
    // { "mp3", "audio/mpeg" }. A row here overrides the platform's for the same extension. NULL / 0:
    // the platform's alone.
    const struct cb_mime_s *mime_types;
    int                  n_mime_types;
    // ---- the Host allow-list (net/router.h), against DNS rebinding ----
    // The hosts this app answers to, as a browser sends Host: "host:port", "[v6]:port", or a bare
    // "host" / "[v6]" for that host at the port serve bound (an app that binds port 0 lists
    // { "127.0.0.1", "localhost", "[::1]" }). Declared, every request is held to it before anything
    // else runs, on every route (the platform's, the app's, a WebSocket upgrade, a file): a Host not
    // listed is 403, none, two or a malformed one 400. A page on a name its owner points at
    // 127.0.0.1 is same-origin with a server on the user's machine, so CORS cannot stop it; its
    // Host still names it. NULL / 0: no check, the default (a server behind an edge, whose Host is
    // the edge's). Boot checks the list (cb_router_host_check).
    const char *const   *host_allow;
    int                  n_host_allow;

    // ---- an MCP server of tools (mcp/mcp.h, docs/PLATFORM.md 2.13) ----
    // The tools a Model Context Protocol client may call, at the OAuth resource path
    // (CBASE_OAUTH_RESOURCE_PATH, /mcp by default): POST serves them, GET is 405. Behind the
    // platform's OAuth server, so boot refuses tools without oauth_server, and a malformed table
    // (mcp.h cb_mcp_check), with a sentence. tools/list keeps the table's order. NULL / 0: no tools,
    // and no route.
    const struct cb_mcp_tool *mcp_tools;
    int                  n_mcp_tools;
    const char          *mcp_name;           // initialize's serverInfo.name (NULL: cb_app.name)
    const char          *mcp_instructions;   // initialize's instructions, or NULL (left out)
    // Who the server is, for a client that shows it (MCP 2025-11-25, Implementation): serverInfo's title, description and
    // websiteUrl, each NULL to leave it out, and one icon, sent inside serverInfo as a data: URL. The icon is a square PNG
    // of at most 10000 bytes (tools/embed.c writes its bytes and the length mcp_icon_len points at); Claude's own rule is
    // 64 to 128 px. NULL: no icon.
    const char          *mcp_title;
    const char          *mcp_description;
    const char          *mcp_website;
    const char          *mcp_icon_png;
    const unsigned long *mcp_icon_len;
    size_t               mcp_max_body;       // a request body's cap, 413 past it (0: 1 MiB), at most CB_ROUTE_MAX_BODY
    // Called before every tool's function, with the same result: a gate the app keeps once (a
    // per-person limit, an account's state, a preamble). One that marks the result failed
    // (cb_mcp_fail) or its arguments bad (cb_mcp_bad_args) answers so and the tool's function is
    // not called; one that only writes text has it run after, its text first. NULL: none.
    void (*mcp_before)(cb_ctx *ctx, const struct cb_user *who, const struct cb_mcp_tool *tool, struct cb_mcp_result *out);
};

// The app this binary serves: the product defines it, one per link.
extern const cb_app *const cb_main_app;

#endif
