# The cbase app API

What a product hands cbase, and what cbase does with it: routes, CORS and the Host allow-list, the store and the product's rows, realtime topics, accounts and the console, the wire, storeless apps, child processes, settings, files, media uploads and an MCP server of tools.
The contract itself is `core/include/cbase/app.h`; this document explains it.

The sections are numbered 2.x because comments in the code cite them by number.
The design of the split that produced this API (the inventory of the monorepo cbase came from, the packager, the provider axis and the staged migration) was the rest of this document, and is now [docs/history/PLATFORM_SPLIT.md](history/PLATFORM_SPLIT.md); the appendix below says in a few lines how cbase came to be.

## 2. The platform API a product implements

The rule: the platform knows column names, an RPC name and a topic format, never what a product's document means.
A product is ONE const struct, `cb_app`, mostly data tables; function pointers appear only where the product's own code has to run.
The product defines it and points `cb_main_app` at it, and each provider's main serves that app (`ctx->app`).
Abridged from `core/include/cbase/app.h`, where every field is documented:

```c
struct cb_app {
    const char *name;                                   // "example": the log tag
    const cb_route_list *const *routes; int n_route_lists;
    bool health_route, ready_route, admin_routes, auth_routes, oauth_server;   // the platform's routes it wants (2.9)
    int  (*selftest)(char *err, size_t cap);            // run once at boot, before anything is served
    int  (*config)(struct cb_config *cfg, char *err, size_t cap);  // the app's own settings
    const cb_job *jobs;               int n_jobs;       // started by name with a key
    const cb_schedule *schedules;     int n_schedules;  // run every every_ms
    const cb_topic_family *const *topics; int n_topics; // what it publishes to (2.3)
    const char *const *cached_paths;  int n_cached_paths;   // public reads an edge may cache
    const struct cb_store_app *store;                   // its rows and its part of an account (2.2)
    bool storeless;                                     // it keeps its own data (2.7)
    bool one_account;                                   // it serves one person: one account, ever (2.5)
    int  (*delete_account)(cb_ctx *, const char *user_id, int *code, int *detail);   // (2.5)
    const cb_admin_call *admin_calls; int n_admin_calls;     // the console (2.5)
    const cb_admin_panel *admin_panels; int n_admin_panels;
    int  (*admin_count)(cb_ctx *, int64_t now_ms); const char *admin_count_label;
    int  (*serve_open)(cb_ctx *, char *err, size_t cap); void (*serve_close)(cb_ctx *);
    const struct cb_metric_def_s *metrics; int n_metrics;    // GET /metrics
    const cb_app_limit *limits; int n_limits;                // its rate limits (2.13)
    const char *account_domain;                         // the domain a username's account email takes
    const char *const *cors_origins;  int n_cors_origins; bool cors_credentials;   // (2.1)
    int req_workers; const char *log_level;             // serve's defaults it ships (2.10)
    const struct cb_mime_s *mime_types; int n_mime_types;    // (2.11)
    const char *const *host_allow;    int n_host_allow;      // (2.1)
    const struct cb_mcp_tool *mcp_tools; int n_mcp_tools;     // an MCP server of tools (2.13)
    const char *mcp_name, *mcp_instructions; size_t mcp_max_body;
    const char *mcp_title, *mcp_description, *mcp_website;   // who the server is (2.13)
    const char *mcp_icon_png; const unsigned long *mcp_icon_len;
    const struct cb_oauth_look *oauth_look;             // the OAuth pages' look (docs/OAUTH.md 4.3)
    void (*mcp_before)(cb_ctx *, const struct cb_user *, const struct cb_mcp_tool *, struct cb_mcp_result *);
};
extern const cb_app *const cb_main_app;
```

[example/src/example_app.c](../example/src/example_app.c) is a whole app: two routes, a job and a schedule.

### 2.1 Routes

A table `{method, pattern, flags, handler}` (`cb_route`, `core/src/net/router.h`), registered after the platform routes the app declares (2.9, items 5 and 6) and the provider's own (the local hub's `/ws`).
The platform refuses an app route that shadows one already registered (router `CB_E_CONFLICT`).

The platform's own routes are the app's to declare (2.9, items 5 and 6), and `oauth_server` is one more: `.oauth_server = true` registers the OAuth 2.1 authorization server's routes (`GET /.well-known/oauth-protected-resource`, the same with the resource path, `GET /.well-known/oauth-authorization-server`, `POST /register`, `GET` and `POST /authorize`, `POST /token`, `POST /revoke`), and an app route of its own then calls `cb_oauth_require` (`core/src/oauth/oauth.h`) to take only a token this server issued.
Left false, none of them is registered, so each is the app's own 404.
Its accounts live in the platform's store, so a storeless app that declares it is refused at boot, and outside dev mode it needs `CBASE_PUBLIC_URL`, the issuer.
It does not need `auth_routes`.
`oauth_look` gives the sign-in pages the product's name, mark, colors and words (OAUTH.md section 4.3).
[OAUTH.md](OAUTH.md) is the whole description.

Handlers run on the request pool under serve (`CB_ROUTE_POOL`, the default), on the loop thread for a route that must not wait (`CB_ROUTE_LOOP`), and once per invocation under Lambda.

A pattern is exact (`/health`), a prefix (`/v1/items/*`), or has path parameters (`/decks/:id/notes/:nid`), which the handler reads decoded with `cb_route_param(req, "id", out, cap)`.
An exact pattern always wins, then a parameter pattern (the one whose first differing segment is literal), then the longest prefix, whatever order they were added in (`net/router.h`).
A route may take a body larger or smaller than `CBASE_MAX_BODY` (1 MiB) with its own `max_body` (at most 1 GiB, for a media upload); serve answers a longer Content-Length 413 from the head alone, before reading the body.
Chunked request bodies stay refused (411): every client sends a Content-Length.

CORS is the app's to declare, and the default is deny (`net/router.h`).
`cb_app.cors_origins` lists the web origins whose pages may call the app, each exactly as a browser sends `Origin`; the deployment may add its own through `CBASE_ALLOWED_ORIGINS` (default empty).
The origin of `CBASE_PUBLIC_URL` (its scheme, host and port, as a browser sends `Origin`, so `https://h.example/prefix` gives `https://h.example`) is always allowed: a page the deployment serves opens its own socket and calls from there.
A listed origin is echoed in `Access-Control-Allow-Origin` with `Vary: Origin`; any other gets no `Access-Control-*` header, and its preflight is answered 403.
`"*"` in either list is any origin, answered `*`; `cors_credentials` adds `Access-Control-Allow-Credentials: true` to an echoed origin, and boot refuses it beside `"*"`.
A WebSocket upgrade, on every socket path (`/ws`, `/ws/public`, an app's own), is held to the same lists: an `Origin` neither names is answered 403 before the handler runs, so it never gets a 101.
An upgrade without `Origin` (a native client, the C SDK's POSIX host, a test) goes ahead, since only a browser sends one and the check exists to stop a browser driven by another site.

The Host allow-list is the app's to declare too, against DNS rebinding (`net/router.h`).
A page on `evil.example` whose name its owner points at 127.0.0.1 is same-origin with a server on the user's machine as far as the browser knows, so CORS cannot stop it; the `Host` header it sends still says `evil.example`.
`cb_app.host_allow` lists the hosts the app answers to, each as `host:port`, `[v6]:port`, or a bare `host` / `[v6]` that means that host at the port serve bound (so an app that binds port 0 writes `{ "127.0.0.1", "localhost", "[::1]" }`).
Once it is declared, every request is held to it before anything else runs, on every route: the platform's, the app's, a WebSocket upgrade (refused with no 101) and a file.
A `Host` that is listed goes ahead (the host compared without case, a missing port read as 80); a well-formed one that is not is 403 "host not allowed".
A request with no `Host`, two of them, or one that is not `host[:port]` is 400, as RFC 9112 3.2 says: a browser always sends exactly one, so only a hand-made request can lack it, and there is nothing to hold it to.
Boot refuses an entry that is not shaped so (a scheme, a path, a wildcard, port 0).
Not declared (NULL / 0), nothing is checked: a server behind an edge (CloudFront, which sends its own Host) is as it was.

### 2.2 The store, and the product's rows

The store is one interface (`core/src/store/store.h`, a table of operations called through `CB_STORE_CALL`) with a backend per provider: SQLite under `local` (`providers/local/src/store/store_sqlite.c`), DynamoDB under `aws` (`providers/aws/src/store/store_dynamo.c`).
The platform's own rows are the accounts and what authentication keeps: users, sessions, refresh tokens, failed sign-ins, linked identities, one-time claims and the OAuth server's clients, authorization codes and grants (each expiring by its own `expires_at`: DynamoDB's TTL, or SQLite's sweep at the next write into the table).

SQLite keeps them in plain tables (`providers/local/sql/schema.sql`, applied at every open in one transaction and stamped with `CB_SCHEMA_VERSION`; a newer database is refused).
DynamoDB keeps them as items on one table through the item layer (`core/src/store/items.h`, which only that backend implements): a string pk and sk, typed attributes, two overloaded indexes, conditional writes, transactions of up to 100 writes, Query with paging, and TTL; the layout is in `providers/aws/src/aws_json.h` ("THE ITEM LAYOUT"), and `core/src/store/rows_auth.c` writes the session, refresh-token and sign-in-failure rows over it.
The item layer's limits are the tightest of every provider, and every backend refuses a write past one the same way (`CB_E_INVALID`, nothing sent), so a product that works on one works on the other.

A product adds its rows through `cb_app.store`, a `cb_store_app` (`store.h`, "WHAT A PRODUCT ADDS TO EVERY STORE"), which every backend installs at open:

- its operations table (`rows`), read by the product's own call macro, so the platform never names a product row;
- on SQLite, its tables (`sql_schema`, applied after the platform's in the same transaction), its prepared statements (`sql_stmts`) and its schema steps (`sql_before`, `sql_upgrade`), written against `core/src/store/store_sql.h`;
- on DynamoDB, its key families (`families`, `family_aliases`) and the shapes of its keys (`key_templates`, which the key-capture check in `make check-dynamo` reads);
- its part of an account: `signup_txn` and `sql_signup` (its rows of a new account, in the account's own transaction), `delete_keys`, `delete_txn` and `sql_delete` (every row of its that hangs off the user, deleted with the account);
- `seed`, the rows it writes into a store that has none.

A product that wants a schema version of its own sets `sql_migrations`, a table of numbered steps (`cb_sql_migration`: version 1, 2, 3, ... contiguous from 1, each with exactly one of `sql` and `fn`), instead of keeping its changes in `sql_schema` and `sql_upgrade`.
The product's version lives in the platform table `cb_app_schema`, so it borrows nothing from `CB_SCHEMA_VERSION`, and `PRAGMA user_version` stays the platform's.
At every open, in the open's one transaction and after the platform's schema, each step newer than the stored version runs in order, then the new version is stored; an open at the same version writes nothing.
A step that fails rolls the whole open back, and the open fails with "app migration N failed: ...".
A database whose stored version is newer than the table is refused, and a table that is not contiguous from 1 (or an entry with both or neither of `sql` and `fn`) is refused before the database is touched.
Before migrating an existing database (a stored version from 1 to n-1, not `:memory:`) the file is copied beside it as `<db>.pre-app<n>`, as the platform's own upgrade keeps `.pre-schema<N>`.
`cb_store_app_version` answers the version applied (0 for a fresh database or a product with no migrations).
The DynamoDB backend ignores `sql_migrations`.

The `REFERENCES` clauses of `sql_schema` are enforced: the local store turns `PRAGMA foreign_keys` on for its connection before anything else runs and refuses to open if SQLite does not answer 1.
`ON DELETE CASCADE` and `ON DELETE SET NULL` work, and a write that names a missing parent, or removes a parent that a child still needs, answers `CB_E_CONFLICT` (as a duplicate key does) with a log line that names foreign keys.
The open's transaction (the schema, `sql_upgrade` and the migrations) runs with enforcement off, as SQLite's recipe for changing a table has it, so a step may rebuild a referenced table: create the new one, copy, drop the old, rename, and the children keep pointing at it.
Before the COMMIT, `PRAGMA foreign_key_check` judges the whole database; a row that breaks its reference fails the open and rolls it back, with a log line that names the migrations that ran ("app migrations 2..3: foreign key violation at commit: ...") or, for a violation the database already held, "foreign key check".
The line gives the number of rows and the table, rowid and parent table of the first five.

### 2.3 Topics, subscriptions and authorization, as data

A push names a target (`cb_rt_to`, `core/src/realtime/realtime.h`): one of the app's topic families with its `{user}` and `{doc}` filled in by `cb_rt_topic`, which refuses any id that could add a level or a wildcard.
A family is declared as data (`cb_topic_family`: a name, a pattern, and whether it is `anonymous`), for example:

| family | pattern | who may hear it |
|---|---|---|
| views | `u/{user}/v` | that user |
| member | `u/{user}/c/{doc}` | that user: one member's own copy of a document's pushes |
| watch | `s/{doc}` | anyone signed in, and anyone at all when the family is `anonymous` |
| chat | `u/{user}/m/{doc}` | that user: a document's messages as one member hears them |

The policy is one fixed rule: a connection may subscribe under `u/<its user>/` and under `s/`, nothing else, and no client may publish.
So who may hear is decided once, at connect, and never by a callback; a product makes a topic private by putting it under the user it is for, and publishes a member's copy to each member's own topic.
Boot refuses a family whose pattern does not start with `u/{user}/` or `s/`, or names anything but `{user}` and `{doc}` (`cb_rt_families_check`).

The transport is the provider's:

- `local`: serve's in-process hub at `GET /ws` (`providers/local/src/realtime/rt_local.c`, frames of `lib/stream_frame.h`: HELLO with a token, SUB a room, REQ a route over the socket, PING), and `GET /ws/public` for a client that never signed in, served only when the app has an anonymous family.
- `aws`: AWS IoT Core over MQTT 3.1.1 (`providers/aws/src/realtime/rt_iot.c`), reached at `/mqtt` through the same CloudFront distribution; its custom authorizer is the same function, answering with the policy above (`core/src/realtime/stream_mqtt.h`), so a broker that authorizes every connection by its token hears an anonymous family only from the signed in.

There is no subscribe-time membership read and no catch-up callback: a client takes its state whole again over HTTP when its subscription goes live.

### 2.4 Per-viewer projection

The platform never projects; it delivers opaque message bytes to a topic (`cb_rt_publish`).
A product computes each viewer's bytes itself and publishes `(target, bytes)` pairs; per-viewer privacy is the per-viewer topic plus the family policy.
A batch (`cb_rt_batch_begin` and `cb_rt_batch_end`) hands several publishes to the transport at once, one lane per user and one for the rooms, each lane in the order published.
Under Lambda an HTTP invocation answers first and then runs what the app deferred (`core/src/after.h`: its pushes, the jobs it wakes, then the edge cache's invalidation), so an answer never waits for the broker; a step that must keep an order of its own (a document's pushes in commit order) takes its own lock.
Under serve a publish is a copy posted to the loop.

### 2.5 Delete-account and the admin console

Delete-account is one function the app supplies, `cb_app.delete_account`, and the console's `users/delete` runs it; a product exposes it to its own clients through a route of its own.
The store's part of the delete is the product's `delete_keys`, `delete_txn` and `sql_delete` hooks (2.2), run with the account's own rows; the function must be idempotent, since a retried delete runs it again.
A storeless app that sets it is refused at boot, since accounts live in the platform's store.

An app used by one person sets `one_account`: once an account exists, every way of making another is refused.
The rule's one owner is the store's account creation (`store.h` `user_create` and `user_create_identity`), which answers `CB_E_CLOSED` with nothing written, decided in the insert's own transaction: the SQL store reads for an account inside the write transaction that inserts, and the item layout writes the item `ACCOUNT#ONE` under the condition that it is absent in the same transaction as the account's items.
So two sign-ups racing on an empty store make one account.
The store learns the switch at open from the linked app, as it learns the app's rows (`cb_store_init`), and no setting turns it off.
Each path answers the refusal its own way: `POST /v1/auth/signup` is `403` with `CBW_ACCOUNT_E_CLOSED`, the OAuth login page says "Sign-up is closed" and stops offering sign-up, and Sign in with Apple refuses an identity no account has with `CBW_ACCOUNT_E_CLOSED` while the linked one still signs in.
The account's delete opens the store to one new account again.

A server that lets strangers make accounts has four more switches, each off by default and kept by the same owner (docs/OAUTH.md section 4.4): `signup_invites` (every new account takes a single-use invite the operator made), `max_accounts` (a cap on the number of accounts, counted in the insert's own transaction, "Sign-up is full" past it), `recovery_codes` (ten one-time codes made with each account, shown once) and the operator's reset, which needs no switch.
Each switch is a field of `cb_app` that is the app's default and a `CBASE_*` variable that wins over it (`CBASE_SIGNUP_INVITES`, `CBASE_MAX_ACCOUNTS`, `CBASE_RECOVERY_CODES`; 2.10).
The SQL store keeps them (schema 14); a server on the DynamoDB store with any of them on refuses to start with a sentence naming the setting.
The console makes invites (`POST /admin/api/invites`, `{"n": 1..100}`) and resets an account (`POST /admin/api/users/reset`, `{"id"}`: a one-time password shown once, every session ended, every passkey and recovery code deleted); at the server's shell `cbase invite [n]` and `cbase reset-user <name or id>` do the same, the second only while no serve holds the database.
A product's own admin call of either name is shadowed by the platform's.

The admin console (`core/src/admin/`, served when the app sets `admin_routes` and `CBASE_ADMIN_TOKEN` is set) is one platform page with its JSON API at `/admin/api/*`: overview, collections, browse, query (SQL on SQLite, PartiQL on DynamoDB, writes only when confirmed), users, logs, config and backups.
A product adds its own calls (`admin_calls`: a method, a name under `/admin/api/`, a handler), the panels the console draws from them (`admin_panels`: a title, the list call, its rows and its cursor), and the overview's one counter line (`admin_count`).
A panel's handler answers through `core/src/admin/admin.h` (`cb_admin_send_json` over a document `core_json.c` wrote), so the JSON containment gate holds for products too.

### 2.6 The wire: the platform's kinds and its refusal

Clients speak a binary wire to cbase, and the platform's part of it is `client/include/cbase/auth_wire.h`, which the server reads too (`core/src/auth/auth_wire.c`):

| kind | owner | what |
|---|---|---|
| 1-5, 7 | platform | SIGNUP, SIGNIN, REFRESH, SIGNOUT, PASSWORD; OIDC (Sign in with Apple) |
| 6 | the first product | skipped by the platform, so the first product's numbers stand |
| 8, 9 | platform | RECOVER (a recovery code or the operator's one-time password, with a new password), NEW_CODES (a new set of recovery codes) |
| 20 | platform | SESSION, the answer to signup, signin, refresh and oidc |
| 21, 22 | platform | SESSION_CODES (a sign-up's session with its recovery codes), CODES (a new set) |
| anything else | the product | declared in its own wire header, which static-asserts its numbers against this one |

Every body starts with two bytes, `[CBW_V][kind]`; integers are little-endian, a str8 is a u8 length then bytes, a str16 a u16 length, a time u48 epoch ms.
Every route answers a refusal (any non-2xx) with the same 10 bytes: `u8 CBW_REFUSAL_FORMAT, u8 why, i32 code, i32 detail`, where `why` is one of `CBW_WHY_*` and an account refusal's `code` is one of `CBW_ACCOUNT_E_*`; a client decodes it into an enum the host localizes, so no host string-matches a server message.
The numbers are on the wire and append-only.

The client SDK (`client/include/cbase/client.h`) owns the session, its refresh, the socket and its calls, retries and backoff; [docs/CLIENT_DESIGN.md](CLIENT_DESIGN.md) is its design.

### 2.7 A storeless app

An app that keeps its data itself (its own database files, opened in `serve_open` and closed in `serve_close`) sets `storeless` in its `cb_app`.
Boot then opens no platform store: no schema is applied, no database file is made, and no `.serve-lock` is taken beside one.
What lives in the platform's store is off: the auth routes answer 503, the console's store views answer 503, `/ready` says `store=none`, and serve's backup restore is not run (a configured bucket is said to back up nothing).
The app's routes, jobs, schedules, console pages and counter run as for any app.
Outside `CBASE_DEV`, serve needs neither `CBASE_JWT_SECRET` nor `CBASE_PUBLIC_URL` for a storeless app: nothing signs or verifies a token, and the public URL is the token issuer, whose one other reader is the console's overview (it shows the default).
A secret that is set is not used (boot says so) and is still held to its length; a public URL that is given still may not name the wildcard address.
A storeless app that still asks for the store is refused at boot with a sentence that names what it asked for: store rows (`cb_app.store`), an account domain, `delete_account`, `CBASE_STORE`, or Sign in with Apple.
The default is false, so every app written before the field opens the provider's store as it always did.
`example/test/unit_storeless.c` serves the example app storeless through `cbase serve`'s ingress and checks that its directory stays empty.

### 2.8 Child processes

`core/src/spawn.h` runs programs from the server's loop: argv, an explicit environment, a working directory, stdin bytes, stdout and stderr each under a cap, a timeout, a kill from the caller, the exit code or signal in one callback on the loop thread.
Each child is its own process group, and serve ends every group still running when it shuts down (SIGTERM, then SIGKILL after the grace).
On Linux the leader also gets `PR_SET_PDEATHSIG`, so it dies with a server that is SIGKILLed; on macOS a SIGKILLed or crashed server cannot clean up, and its children run on until they end.
An optional socketpair on the child's fd 3 carries lines both ways; cbase knows no protocol over it, and an overlong line closes the channel, not the child.

### 2.9 Upgrading a product across the HTTP changes

A product that consumes cbase from before the CORS, path parameter and body cap changes makes three edits, and the compiler or boot names each one it misses; a local server makes a fourth.
A product from before the platform routes became opt-in makes the fifth and sixth, which nothing names for it: its `/health`, `/ready`, console or account routes simply answer 404.

1. **Route rows.** `cb_route` gained `max_body` after `inline_us`, so a positional row such as `{ "GET", "/v1/x", CB_ROUTE_POOL, h_x, 0 }` fails `-Wmissing-field-initializers`.
   Prefer designated initializers, which name what they set and survive the next field: `{ .method = "GET", .pattern = "/v1/x", .flags = CB_ROUTE_POOL, .fn = h_x }`.
   The least edit is a trailing `, 0` on each positional row: `{ "GET", "/v1/x", CB_ROUTE_POOL, h_x, 0, 0 }`, which keeps the server's `CBASE_MAX_BODY`.
2. **`cb_handle` and `cb_core_http` take a mutable `cb_http_req *`**, since they bind the route's path parameters into it before the handler runs.
   A caller that passed a `const cb_http_req *` (a test, an ingress of its own) passes a non-const one; handlers keep `const cb_http_req *req`.
3. **CORS is denied by default**, browsers' WebSocket upgrades included.
   A product that relied on the old default (`Access-Control-Allow-Origin: *` for every origin) keeps today's behaviour by declaring it in its `cb_app`:
   `static const char *const ORIGINS[] = { "*" };` with `.cors_origins = ORIGINS, .n_cors_origins = 1`.
   Better is the list of origins its pages are served from, `{ "https://app.example.com", "https://www.example.com" }`.
   The deployment's `CBASE_ALLOWED_ORIGINS="*"` does the same without a code change, but it now defaults to empty, in the templates (`cbase.yaml`, `deploy.sh`, `vm.yaml`) too.
4. **A server on the user's own machine declares its Host allow-list** (2.1), since CORS alone does not stop DNS rebinding.
   Nothing breaks without it: the default is no list, and a product behind an edge leaves it so.
   A local one adds `static const char *const HOSTS[] = { "127.0.0.1", "localhost", "[::1]" };` with `.host_allow = HOSTS, .n_host_allow = 3`, each a bare host meaning the port serve bound, so port 0 works.
   Its own tests then send a listed `Host` with the bound port: cbase's test client sends `Host: 127.0.0.1` with no port, which such a list refuses (403), and a request with none is 400.
5. **The platform's routes are declared by the app, and off by default.**
   `cb_app` gained `bool health_route` (`GET /health`), `bool ready_route` (`GET /ready`) and `bool admin_routes` (the console: `GET /admin` and `/admin/api/*`).
   One left false is not registered at all, so a request to it is the app's own 404, or the app's own route when it has that path.
   A product keeps what it had by declaring each it uses: `.health_route = true, .ready_route = true, .admin_routes = true`.
   A load balancer's or deploy check's probe needs `health_route`, and a readiness probe `ready_route`.
   `admin_routes` still serves the console only once `CBASE_ADMIN_TOKEN` is set; without it, the token is ignored and boot warns that no console is served.
6. **The account routes are declared by the app too, and off by default.**
   `cb_app` gained `bool auth_routes`: `POST /v1/auth/oidc`, `signup`, `signin`, `refresh`, `signout` and `password`.
   Left false, none is registered, so each is the app's own 404; a client that signs in needs `.auth_routes = true`.
   Accounts live in the platform's store, so a storeless app that declares them is refused at boot, with a sentence naming `cb_app.auth_routes`.
   `POST /v1/auth/oidc` is a `CB_ROUTE_SLOW` route: it waits on the identity provider (the key set, Apple's code exchange) for up to 5 s, so it runs on the slow pool and never holds a request worker.
   An app that declares the account routes therefore has a slow pool (`slow_workers`, `slow_queue`), and a sign-in with an identity provider that finds it full is answered 503 at once.
7. **`cb_http_query_get` is gone (v0.1.5); `cb_http_query_find` is the one query lookup** (`core/src/net/http.h`), and the compiler names every call left.
   It returns the value's length, `CB_E_NOT_FOUND` for an absent key, `CB_E_FULL` for a value longer than `cap - 1` and `CB_E_INVALID` for a query that does not read, so a handler can answer "no key" and "a bad value" apart.
   Each old call has a one-line replacement that keeps its meaning: `if (cb_http_query_get(r, k, v, n))` becomes `if (cb_http_query_find(r, k, v, n) >= 0)`, and its `!` form becomes `< 0`.
   A call that also tested `v[0]` (present and not empty) becomes `> 0`.
8. **`make serve` and `cbase serve` default to `127.0.0.1:8642`** (`CB_LISTEN_DEFAULT`, `core/src/config.h`), where `make serve` was on 3000 and serve alone on 8080.
   Nothing names it: a product that relied on the old port keeps it with one line in its Makefile, `APP_SERVE_LISTEN := 127.0.0.1:$(or $(PORT),3000)`, or sets `CBASE_LISTEN` where it runs serve itself.
9. **The server's build flags are `SERVER_CFLAGS` and `SERVER_LDFLAGS`** (cbase.mk's header).
   `APP_CFLAGS` and `APP_LDFLAGS` are cdom.mk's, for a browser UI's wasm module, so a product that builds both in one Makefile gives each side its own flags.
   A server Makefile renames `APP_CFLAGS` to `SERVER_CFLAGS` and `APP_LDLIBS` to `SERVER_LDFLAGS`.
   One it misses stops the build with a sentence naming the new name: `APP_LDLIBS` always, and `APP_CFLAGS` when the Makefile sets no `APP_WASM` (cdom.mk reads `APP_CFLAGS` only in its `APP_WASM` rule).
10. **`CBC_C_READ` is gone; a call's resend and its failure speed are two flags** (`cbase/client.h`, "HOW LONG A DEAD SERVER TAKES TO BE HEARD"), and the compiler names every use left.
   `CBC_C_IDEMPOTENT` is the old flag's meaning, and its bit: the call is sent again after a loss and after a 503 busy, so a C call renames `CBC_C_READ` to `CBC_C_IDEMPOTENT` and behaves as before.
   `CBC_C_FAIL_FAST` is new: a lost call is finished at once with `CBC_WHY_LOST`, idempotent or not, so a page can say "the server is down" at once instead of after about 3.5 s of resends.
   The TypeScript layer exports both under the same names, and its `get` defaults to `CBC_C_IDEMPOTENT`.
11. **The startup line ends with a URL to click**: `cbase: listening 127.0.0.1:8642 http://127.0.0.1:8642/` (`core/src/ingress_process.h`; a wildcard host's URL names the loopback).
   A parser that reads the address as the word after `cbase: listening ` (up to the first blank) keeps working, as amgi's `ui/tools/e2e.sh` and `test/parity/servers.mjs` do.
   One that took the port as everything after the line's last `:` reads `8642/` now, and takes it from the third word instead.

### 2.10 Serve's settings an app ships, and CBASE_ENV_FILE

A few of serve's settings have a default the app may ship in its `cb_app`, in the block "serve's defaults" at the end of `cbase/app.h`.
The order is always the same: cbase's default, then the app's, then the `CBASE_*` variable, which wins whenever it is set and not empty.
Zero or NULL in the field leaves cbase's default, so an app that sets nothing is unchanged, and boot refuses a value out of range with a sentence, even when the variable overrides it.

- `req_workers`: serve's request pool, the threads every `CB_ROUTE_POOL` handler runs on, 1 to 256 (cbase's default 1; `CBASE_REQ_WORKERS`).
  An app whose handlers hold their thread on a remote call sets as many as it wants waiting at once: amgi's Gemini calls hold one for up to about 30 s, so it ships `.req_workers = 12`.
- `slow_workers`: serve's slow pool, the threads every `CB_ROUTE_SLOW` handler runs on, apart from the request pool, 1 to 256 (cbase's default 4; `CBASE_SLOW_WORKERS`).
  Serve starts it only when some route is slow: an app's own, or cbase's `POST /v1/auth/oidc` (`auth_routes`).
  A route marked `CB_ROUTE_SLOW` (a handler that holds its thread on a remote call for seconds or minutes) never holds a request worker, so the fast routes (a status poll, a file) are never queued behind it.
  amgi's Gemini calls are slow routes, so it ships `.slow_workers = 12`, and its fast routes keep cbase's one request worker.
  Under a one-shot platform (Lambda) every handler runs in place and the flag changes nothing.
- `slow_queue`: how many slow requests may wait for a slow worker once every one is busy, 0 to 4096 (cbase's default 0, no queue; `CBASE_SLOW_QUEUE`).
  With none, a slow request starts at once or is refused at once: one that waited would wait for a whole slow handler to end, minutes with nothing on the wire.
- `slow_full`: the answer to a slow request that finds every slow worker busy and the queue full, written as a handler writes one, at once and never queued.
  It runs on the loop thread and must not block; the host and origin checks have passed, and CORS is added after it.
  NULL is cbase's answer: `503` with the text body `server busy` and `Retry-After: 5`.
  A socket's REQ to a slow route is refused the same way (its status and body).
  amgi answers its own wire format's `notStarted` here.
- `signup_invites`, `max_accounts` and `recovery_codes`: sign-up's invites, the account cap (0 is none, up to 1000000000) and recovery codes (2.5; `CBASE_SIGNUP_INVITES`, `CBASE_MAX_ACCOUNTS`, `CBASE_RECOVERY_CODES`). Unlike the fields above, a variable given as `0` turns the app's default off.
- `log_level`: the least level the log keeps, `"debug"`, `"info"`, `"warn"` or `"error"` (cbase's default `"info"`; `CBASE_LOG_LEVEL`).
  amgi ships `"warn"`.
  The startup line on stdout, `cbase: listening <host>:<port> <url>`, is not the log's and is printed at every level, so a parent that waits for it works whatever the app ships.

Ctrl-C is SIGTERM: serve drains on SIGINT as on SIGTERM (requests in flight finish, WebSockets get 1001), then calls the app's `serve_close` and exits 0 (`core/test/unit_serve_knobs.c` sends it to a real `cbase serve` with a request in flight).
The drain closes the listener at once, closes each idle connection, and answers every request that had begun to arrive (or whose bytes were already waiting in the socket) before it stops, waiting up to 10 s.

Serve supports systemd's socket activation.
When `LISTEN_PID` is serve's own pid and `LISTEN_FDS` is at least 1, serve listens on the socket it inherited at fd 3 instead of binding `CBASE_LISTEN` (a different port there is warned about, and the startup line names the inherited socket's port); with no `LISTEN_FDS` it binds as before.
The service manager keeps its own copy of the socket, so while serve restarts, connections queue in the socket's backlog for the next serve instead of being refused: this is how `./cbase deploy` restarts a VM app without downtime (`cbase-<app>.socket`, `tools/cbase.d/vm_unit.socket`).
A WebSocket open across the restart is closed with 1001 and reconnects to the new serve, which has only what the store holds; an app that keeps state in memory (a game, a hub) writes what must survive a restart to its store, at the latest in `serve_close`.
`core/test/unit_socket_activation.c` plays the service manager: it holds the socket across two serves and checks that a connection made during the drain and one made while no serve runs are both answered, by the second.

`CBASE_ENV_FILE`, when set, names a file of `KEY=VALUE` lines that `cb_config_load` reads into the environment before anything else is read (`core/src/env_file.h`).
A key the environment already holds, even as an empty string, keeps its value, so the shell's variables override the file.
The app reads its own settings from it as it reads any variable, with `getenv`: amgi's `.env.local` holds `GEMINI_API_KEY` and `GEMINI_API_BASE`.
The format is strict, and what breaks a rule is refused rather than guessed at:

- One setting per line, nothing before the key, and no blank on either side of the `=` (refused, not trimmed).
- A key is a letter or `_`, then letters, digits and `_`, and appears once in the file.
- The value is the rest of the line as written: no shell expansion (`$HOME` stays `$HOME`) and no escapes; it may be empty.
- A value wrapped in a pair of single or double quotes loses the pair and nothing else, and a `#` inside the quotes is part of it (`"abc # x"` is `abc # x`); a value that opens a quote and does not close it at the end of the line is refused.
- In an unquoted value a `#` after a space or a tab starts a comment, as Node's `process.loadEnvFile` reads it, so a `.env.local` written for Node reads the same: `KEY=abc # my key` is `abc`, the blanks before the `#` trimmed. A `#` with no blank before it is part of the value (`a#b`). An unquoted value with no comment that ends in a blank is refused.
- A line that starts with `#` is a comment, a line of nothing or only blanks is skipped, and a `\r\n` line end reads as `\n`.

A file that cannot be read, is larger than 1 MiB, holds a NUL byte or has a line that breaks a rule refuses the boot with a sentence that names the file and the line's number, and nothing from it is set.
`core/test/unit_env_file.c` holds a case for each rule.

### 2.11 Answering with files

`core/src/net/files.h` serves a local web app's shell, assets and media from disk, in four calls a handler makes:

- `int cb_send_file(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res, const char *path, const char *content_type, const char *cache_control)` answers with the file: 200, its Content-Type (`NULL`: by extension), the given Cache-Control, and Content-Length its size; a HEAD gets the head alone, a missing file or a directory 404, an unreadable one 403.
  It returns the status, so a single-page route is one line: `cb_send_file(ctx, req, res, index_html, NULL, "no-store");`.
- `int cb_path_join(const char *base, const char *name, char *out, size_t cap)` turns one name from the request (`cb_route_param`'s, already decoded) into the real path inside `base`, refusing an empty name, `.`, `..`, a `/`, a `\` or a control byte (`CB_E_INVALID`), and anything that resolves outside `base`'s real path, which is what a symlink out of it does (`CB_E_FORBIDDEN`).
- `int cb_serve_dir(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res, const char *dir, const char *rel, const char *cache_control)` is a directory under a prefix route (`"/assets/*"`, `rel` the path below its stem): each segment percent-decoded and held to the same rule, so `%2F`, `%00` and `..` are 404, a symlink out is 403, a directory is 404 and never listed, and only GET and HEAD are answered.
- `const char *cb_mime_type(const cb_app *app, const char *path)`: the app's table `cb_app.mime_types` first (`{ "pack", "application/x-amgi-pack" }`, an extension without its dot, compared without case), then the platform's (html, css and js with `charset=utf-8`, wasm, svg, png, jpeg, gif, webp, ico, txt, json, map, the fonts, mp3, wav, ogg, m4a), else `application/octet-stream`.

Every path these calls take (`path`, `base`, `dir`) is opened as given, so a relative one resolves against serve's working directory, not the source file or the binary.
Under `make serve` that directory is `APP_SERVE_DIR` (cbase.mk; the default is the directory of the Makefile make read), so a product whose Makefile sits in `server/` and whose page is at `ui/out/index.html` from the repository root sets `APP_SERVE_DIR := ..` and passes `"ui/out/index.html"`.
A product that runs its binary by hand runs it from that same directory, or passes absolute paths.
A file is opened per request and never cached, so a rebuild on disk is what the next request gets.
Under serve's HTTP/1.1 the body is never held: serve writes it from the descriptor 256 KB at a time as the socket takes it (`net/server.c`), so a 40 MB file costs one chunk of memory, and a request pipelined behind it waits for its last byte.
On any other transport (a one-shot platform's event, a socket's REQ), which `cb_http_req.stream_ok` tells apart, the same call reads the file whole into the body.
Not done, on purpose: Range and Accept-Ranges (Safari's audio wants them later; the place is `cb_send_file`, answering 206 from the same descriptor), ETag, compression and listings.
`example/test/unit_web.c` serves amgi's shape over a real serve: every type, the single-page routes, every traversal shape, HEAD, a 6 MB and a 40 MB file streamed whole (the servers' resident peak stays a few MB), and a pipelined request.

### 2.12 Media uploads

A product lets a client upload an image straight to the object store: the server hands out a signed form, and the browser posts the file to the store, so the file never passes through cbase.
The settings are `CBASE_MEDIA_BUCKET`, `CBASE_MEDIA_REGION` and `CBASE_MEDIA_PREFIX`, all three or none.
The prefix starts with `_media/` and ends with `/m/` (the deploy tool's `CBASE_MEDIA = on` serves `/m/*` from the app's `_media/<app>/m/`), and a malformed one refuses the boot.
The call is `int cb_media_post(const char *content_type, uint64_t max_bytes, int64_t now_ms, cb_media_form *out)` (`core/src/media.h`).
It fills `out` with a URL and the form's fields in the order they are posted, and the client sends them with the file as the last part of a `multipart/form-data` POST.
Free the form with `cb_media_form_free`.

What the form fixes, and so what the client cannot change:

- The key is the platform's: the prefix, 32 lowercase hex characters from 16 random bytes, and the type's extension (`.jpg`, `.png` or `.webp`).
  The client never names a key, and the policy holds that exact key, never a prefix of it.
- The type is `image/jpeg`, `image/png` or `image/webp`, compared exactly.
  SVG is a document that can run script, and `IMAGE/PNG`, a parameter or a blank is refused with `CB_E_INVALID`.
- The size is 1 byte up to `max_bytes`: at most 10 MiB, and 5 MiB when `max_bytes` is 0.
- The form is good for 300 seconds from `now_ms`, which the caller passes (the time is read from the host's clock, never inside the form's code).
  300 is what the instance role's credentials leave, since `cb_aws_creds_get` keeps them until 5 minutes before they expire.
- The store checks all of it as it takes the bytes, and refuses a field the policy does not name.

Each form lets its holder store one file in the bucket, so the product hands one out only from a route that checks who is asking (a signed-in user) and limits how often (`core/src/rate_limits.h`), and records the key it gave, since the platform keeps no list of uploads.
`cb_media_post` answers `CB_E_STATE` when the three settings are not set.
It needs an object store backend linked, which today is the aws provider: `CBASE_PROVIDERS := local aws` keeps SQLite under `cbase serve` and links the aws provider for the store.
A deployment that sets `CBASE_MEDIA_BUCKET` without a linked backend that can make a form does not start, and the message names the setting.
`cb_media_post_with(blob, prefix, ...)` is the same call over a given place, which the tests use with a fake.

A local run points the store at `tools/cbase.d/test/fake_aws.c` with `AWS_ENDPOINT_URL_S3=http://127.0.0.1:<port>`, dummy keys, and the fake's `--secret` the same as `AWS_SECRET_ACCESS_KEY`.
The URL is then `<endpoint>/<bucket>` (path style), and an `http://` endpoint is refused for any `amazonaws.com` host.
Start the fake with `--cors-origin` for the page's origin and `--data DIR` to keep the objects across a restart.
`providers/aws/test/smoke_s3_post.c` is the worked example: a form made, posted, read back, and refused in eight ways.

### 2.13 An MCP server

A product that sets `mcp_tools` serves a Model Context Protocol server of tools, so an MCP client (a Claude custom connector, the MCP SDKs) can call them for a signed-in person.
The module is `core/src/mcp/mcp.h`; its JSON is the platform's, in `core/src/core_json.c`, so the product writes none and names no JSON file to the gate.
It is tools only: no session, no server-sent events, no resources, prompts or sampling, no paging and no `outputSchema`.

The fields of `cb_app`:

- `mcp_tools`, `n_mcp_tools`: the table; `tools/list` keeps its order.
- `mcp_name`: `initialize`'s `serverInfo.name` (`NULL`: the app's `name`); `serverInfo.version` is cbase's version.
- `mcp_title`, `mcp_description`, `mcp_website`: `serverInfo`'s `title`, `description` and `websiteUrl`, for a client that shows who the server is; each is left out when `NULL`.
- `mcp_icon_png`, `mcp_icon_len`: `serverInfo`'s one icon, a square PNG of at most 10000 bytes that the product embeds (`APP_EMBED`, cbase.mk); it is sent as a `data:` URL with its size read from the file.
- `mcp_instructions`: `initialize`'s `instructions`, or `NULL` to leave it out.
- `mcp_max_body`: a request body's cap, `0` for 1 MiB, at most `CB_ROUTE_MAX_BODY`.
- `mcp_before`: called before every tool's function with the same result, for a gate the app keeps once (a per-person limit, an account's state).
  A gate that calls `cb_mcp_fail` or `cb_mcp_bad_args` has answered the call and the function is not run; one that only writes text has the function run after it, its text first.

THE ROUTE.
When the app declares tools, the platform registers POST and GET at `CBASE_OAUTH_RESOURCE_PATH` (`/mcp` by default), behind its OAuth server (docs/OAUTH.md), so boot refuses `mcp_tools` without `oauth_server`, with a sentence.
Every request is held, in this order:

1. An `Origin` header listed neither in `cors_origins` nor in `CBASE_ALLOWED_ORIGINS`, and not the origin of `CBASE_PUBLIC_URL`, is answered 403 (the router's own list check, the one a WebSocket upgrade meets); a listed one also gets the router's CORS headers.
   An allowed origin of `*` (in `cors_origins` or `CBASE_ALLOWED_ORIGINS`) lists every origin, so the check, which is the transport's protection against DNS rebinding, never refuses.
2. `cb_oauth_require(ctx, req, res, "mcp", &who)`: a 401 or 403 from it starts a client's sign-in.
3. An `MCP-Protocol-Version` header, when there is one, must be `2025-11-25`, `2025-06-18` or `2025-03-26`, or the answer is 400.
4. A body over `mcp_max_body` is 413, from the head, before it is read.

GET is 405 with `Allow: POST`, after the Origin rule.
Every answer is `Content-Type: application/json` and `Cache-Control: no-store`, the refusals above as JSON-RPC errors with a null id.

THE EDGE.
The body is read by a strict parser of its own before any tool runs.
It is -32700 (HTTP 400, a null id) for invalid UTF-8, a lone or misordered surrogate escape, a key twice in one object (compared unescaped), nesting deeper than 16 (the top object is 1), or anything after the value.
It is -32600 (HTTP 400, a null id) for valid JSON that is not one JSON-RPC 2.0 message: a batch, no `"jsonrpc": "2.0"`, an id that is not a string or a number, or neither a method nor a result or an error.
A notification (no id) and a client's response are 202 with no body.

THE METHODS.
`initialize` offers the client's protocol version when it is one of the three, else `2025-11-25`, and capabilities `{tools: {}}`.
`ping` is `{}`.
`tools/list` writes each tool's name, title (when set), description, annotations from its flags (`readOnlyHint`, `destructiveHint`, `idempotentHint`) and an `inputSchema` made from its parameters.
`tools/call` finds the tool by `params.name` (-32602 for an unknown one) and holds `params.arguments` (absent is `{}`) to the table: a required member absent, a kind outside the mask, an enum or `max_len` failure, a string holding a NUL, or a strict object's unknown member is -32602, naming the parameter's path (`argument opts.tags[2]: must be string`).
Then `mcp_before` runs, then the function, and the answer is `{content: [text blocks], structuredContent (when written), isError}`.
A function that answers anything but `CB_OK` is -32603 "internal error", logged with the tool's name and nothing else sent; a result over 8 MiB (`CB_MCP_RESULT_MAX`) is -32603 "result too large", logged.
Any other method is -32601.
A refusal that carries an id is HTTP 200.

A TOOL'S FUNCTION reads its arguments with the getters (`cb_mcp_arg_str`, `_i64`, `_f64`, `_bool`, `cb_mcp_get`, `cb_mcp_iter_of` and `cb_mcp_next`), each answering `CB_OK`, `CB_E_NOT_FOUND` (absent), `CB_E_NULL` (null), `CB_E_INVALID` (another kind) or, for a string that does not fit, `CB_E_FULL`, and writes its answer with the result calls (`cb_mcp_text`, `cb_mcp_textf`, `cb_mcp_fail`, `cb_mcp_bad_args`, and `cb_mcp_obj` ... `cb_mcp_end` for `structuredContent`).
An integer is exact: `1` and `-1` read as `int64_t`, and `1.0`, `1e3` and `9223372036854775808` do not.

A tool with `CB_MCP_STRICT` refuses a call whose arguments hold a member its params do not name (-32602, `arguments: has an unknown member "x"`), and its `inputSchema` says `"additionalProperties":false`; a param's `.strict` does the same inside it.

THE SLOW LIMIT.
A router picks a route's pool before the body is read, so it cannot know which tool a POST calls.
When any tool is `CB_MCP_SLOW`, the whole route is `CB_ROUTE_SLOW`, so every call, and `initialize`, `ping` and `tools/list`, runs on the slow pool (sized by `slow_workers` and `slow_queue`); otherwise all of it runs on the request pool.

A table, as `example/mcp_todo/src/mcp_todo_app.c` declares its own:

```c
static const char *const COLOURS[] = { "red", "green", NULL };
static const cb_mcp_param PAINT[] = {
    { .name = "colour", .kinds = CB_MCP_STRING, .required = true, .enum_values = COLOURS },
    { .name = "coats", .kinds = CB_MCP_INTEGER | CB_MCP_NULL, .description = "1 when null" },
};

static int paint(cb_ctx *ctx, const cb_user *who, cb_mcp_val args, cb_mcp_result *out) {
    char colour[8];
    int64_t coats = 1;
    cb_mcp_arg_str(args, "colour", colour, sizeof colour, NULL);   // CB_OK: the table held it
    cb_mcp_arg_i64(args, "coats", &coats);                         // absent or null: stays 1
    cb_mcp_textf(out, "painted %s, %lld coats", colour, (long long)coats);
    return CB_OK;
}

static const cb_mcp_tool TOOLS[] = {
    { .name = "paint", .description = "Paints the wall.", .params = PAINT, .n_params = 2, .flags = CB_MCP_IDEMPOTENT, .fn = paint },
};

static const cb_app APP = {
    .name = "painter",
    .oauth_server = true,
    .account_domain = "painter.local",
    .mcp_tools = TOOLS,
    .n_mcp_tools = 1,
};
```

`core/test/unit_mcp.c` holds the module in process (the getters, the edge, validation, the schema byte for byte, the route), `core/fuzz/fz_mcp.c` fuzzes the edge and the getters, and `example/mcp_todo`'s smoke is the end-to-end oracle: a real `cbase serve`, the OAuth trip, then the tools.

### 2.14 Rate limits the app declares

A product declares its own rate limits in `cb_app.limits` and `n_limits`, the way it declares its metrics, and takes from them by index in its handlers.
The platform owns the buckets, the clock and the 429 answer.
The platform's own limits (`cb_limit_kind`, `core/src/rate_limits.h`) and their `CBASE_LIMIT_*` settings are unchanged.

```c
typedef struct { const char *name; int burst; int64_t window_ms; } cb_app_limit;   // cbase/app.h

enum { L_WRITES, L_N };                                  // the app's enum beside its table
static const cb_app_limit LIMITS[L_N] = { { "writes", 60, 60000 } };   // 60 a minute
// in the cb_app: .limits = LIMITS, .n_limits = L_N

static void h_write(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    if (!cb_app_limit_within(ctx, L_WRITES, account_id, res)) return;   // answers 429 with Retry-After
    ...
}
```

Each limit is a token bucket per key: `burst` takes at once, refilled evenly over `window_ms`.
The key is the product's choice, usually an account id or a viewer address (`cb_viewer_key`).
The app's limits are extra kinds after the platform's in the same bucket table, with the same keyed hash, memory bound and eviction.

The calls are declared in `core/src/rate_limits.h` and defined in `core/src/app_limits.c`:

- `cb_app_limit_take(ctx, limit, key, &retry_s)` takes one and answers false when refused, with `retry_s` the whole seconds until one is back.
- `cb_app_limit_peek` answers the same without taking, for a limit counted on failures only.
- `cb_app_limit_within(ctx, limit, key, res)` takes one and, when refused, writes the 429 (`cb_refuse_limited`, `core/src/net/refuse.c`: the one owner of that answer, with `Retry-After` and the refusal body of `CBW_WHY_BUSY`) and answers false.

An empty or NULL key is not limited, as for the platform's kinds.
An index outside the table is a programming error: it is logged once and refused (false), never allowed and never a crash.
The limits are per process, as the platform's are (`core/src/rate_limits.h` says what that means on each provider), so a caller spread over several processes gets each one's allowance.
The clock is the auth clock (`cb_auth_now`), which a test sets.

Boot refuses a table with a message that names the entry when:

- a name is empty, longer than 32 characters, has a character outside `a-z`, `0-9` and `_`, or is used by an earlier entry;
- a burst is below 1;
- a window is outside 1000 to 86400000 ms;
- the table has more than `CB_APP_LIMITS_MAX` (16) entries.

No setting overrides an app's numbers: they are the product's own.
`core/test/unit_app_limits.c` holds the tests: the buckets on a test clock, the boot refusals, and an in-process route answering 429.

### 2.15 Local backups

The local provider keeps its SQLite database in one backup place (`providers/local/src/store/backup.h`): restored at start when the database file is missing, copied every `CBASE_BACKUP_INTERVAL_S` seconds when it changed.
The place is a bucket (`CBASE_BACKUP_BUCKET`) or a local directory (`CBASE_BACKUP_DIR`), never both; the directory is a `cb_blob` backend (`blob_dir.h`) whose put writes a temporary file, fsyncs it, renames it and fsyncs the directory.
RUNBOOK.md's backup section is the operator's view of these settings.

| setting | default | range | meaning |
| --- | --- | --- | --- |
| `CBASE_BACKUP_BUCKET`, `CBASE_BACKUP_REGION` | region `us-east-1` | | the bucket place |
| `CBASE_BACKUP_DIR` | | an existing directory owned by the serving user, not group or world writable, not the database's directory | the directory place |
| `CBASE_BACKUP_KEY` | `cbase/latest.sqlite` | a relative key of at most 255 characters, every segment a name (not empty, `.` or `..`), and (directory place) not the database file | the object (a path under the directory) |
| `CBASE_BACKUP_INTERVAL_S` | 60 | 1 to 86400 | the tick |
| `CBASE_BACKUP_KEEP_DAYS` | 14 | 1 to 3650 | UTC days of dailies kept under `<key>.daily/<YYYY-MM-DD>` |
| `CBASE_BACKUP_HOOK` | | an absolute path to an executable | run after each daily copy with its path (directory) or key (bucket) |
| `CBASE_BACKUP_HOOK_TIMEOUT_S` | 600 | 1 to 86400 | the hook is killed after this |
| `CBASE_BACKUP_PING_URL` | | an `https://` URL of printable characters, none of them a blank or `#` | POSTed after a daily copy (and its hook) succeeded, `<url>/fail` after a failure |

Every number is read with `lib/num_parse.h`.
A value out of range (the interval included), a key that is not a key or names the database file, a hook that is not an executable by an absolute path, or a URL that is not `https://` or holds a blank, a control character or `#` refuses the start.
The day is the UTC day, from `cb_civil_from_days` (`core/src/util/clock.h`) on the wall clock.
The first successful backup of a day also puts the daily, which holds the SQLite database only (a write-behind layer's manifest and segments are the product's to back up); the oldest dailies are deleted through the blob's `del` (a place without one keeps them, said once in the log).
A daily is written only for a day after the last one: a clock stepped back rewrites no earlier daily, and the log says so once.
The sweep is skipped, with a WARN naming both days, when the day is more than two days past the last daily, so a clock that jumped forward ages nothing out.
The last daily and the hook's history survive a restart: `<db>.backup-daily` beside the database holds the day of the last daily on its first line (all a marker of before held, so one still parses), then `daily_ms`, the hook's last run (`hook_ms`, `hook_ok`, `hook_exit`) and the day it still owes (`hook_owed`, `hook_tries`), written atomically after each daily and each run of the hook.
It is read at `cb_backup_configure`, so the status says the last daily and the hook's last run from the start, and a directory place is asked for today's daily as well.
A restart on a day that has its daily keeps no second one and sends no check-in.
The day's hook is owed in the marker before it runs: a crash during the run leaves the debt, and the restart's first tick runs the hook again.
A marker lost while the directory place has today's daily owes the hook too (a second run replaces the same copy).
A failed hook is tried again on later ticks after 5 minutes, then 10, 20, 40 and 80 (at most 2 hours), six runs in all counting a restart's; then the day is given up with one WARN, and so is an owed day that a newer daily replaces.
The check-in that told a failure hears from the next successful backup, even when the day's daily is already done.
The hook runs on the backup job thread through the child supervisor (`core/src/spawn.h`: an argv, its own process group, SIGTERM then SIGKILL on timeout, every other descriptor closed) with serve's environment minus every name that starts with `CBASE_` and every name that ends with `_SECRET`, `_KEY`, `_TOKEN` or `_PASSWORD`.
Its exit status and the last lines of its stderr are logged; a failing hook is a failed off-site step, not a failed backup.
The status is `cb_backup_get_status`: the times of the last good backup, the last daily, the hook's last run and how it ended (these two from the marker's history, across a restart) and the last failure with its reason, and this process's counts; each backup also logs it as one INFO line.
An app reads the same status with `cb_backup_read_status(ctx, &st)` (`cbase/backup.h`), which also carries the off-site hook's last run (its time, whether it exited 0, its exit status); it goes through the provider's `backup_status`, so under a provider that runs no backup, or serve with no backup place, it reads `running` false and zeros.
The platform's metrics rows (`core/src/metrics.h`) stay four: they are read from `ctx->stats`, which the local provider's backup does not feed, so the backup's status is the log line and the getter until the console shows it.

## Appendix: how cbase came to be

cbase began on 2026-10-13 as the backend of foolish, a card game, written in C to replace Supabase, and ran it in production on AWS Lambda and DynamoDB from 2026-10-14, then on one small VM under `cbase serve` from 2026-10-19.
From 2026-10-17 it was split from the inside: everything that knew the game moved behind this API, a second axis put each cloud behind a provider (`providers/local`, `providers/aws`, and a `providers/gcp` slot), and gates were added so that neither side could name the other again (the name gate, the compiler gate, the symbol gate).
On 2026-11-08 it left the monorepo as a repository of its own, which products take as a submodule.
The design of that split, stage by stage, is [docs/history/PLATFORM_SPLIT.md](history/PLATFORM_SPLIT.md); foolish's own records are in its repository, https://github.com/alexsave/foolish.
