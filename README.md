# cbase

cbase is a backend platform in C: `cbase serve` is one process with HTTP, WebSockets, its own MQTT hub, auth, jobs and a SQLite store, an app links in as its own server binary, and a C client SDK talks to it over a binary wire.
`cbase/tools/cbase deploy`, a Python program that `tools/cbase` launches, puts that binary on an AWS VM behind CloudFront, with the app's static files in S3.
It exists so that a small product runs on almost nothing: foolish's whole production runs as one `cbase serve` process on one t4g.nano.

What is in the box, taken a la carte (a product links only the parts it needs, and build gates prove that nothing else got in):

- **Core** (`core/`): the server, the app API (`core/include/cbase/app.h`), auth, realtime, jobs, schedules, the admin console, and child processes run from the server's loop (`core/src/spawn.h`).
- **Providers** (`providers/`): `local` is one process on SQLite (`cbase serve`), which can also run storeless, with the app keeping its own data; `aws` is Lambda, DynamoDB and IoT Core.
- **Client** (`client/`): a sans-IO C core (`client/include/cbase/client.h`) with a POSIX host, a wasm build with TypeScript over it, and Swift over it.
- **HTTP/2 and gRPC** (`core/src/net/h2.h`, `core/src/net/grpc.h`): unary gRPC calls from C with no protobuf library, usable on their own ([docs/H2.md](docs/H2.md)).
- **The deploy tool** (`tools/cbase`): groups, deploys and undeploys on AWS from a `cbase.conf` ([below](#cbase-deploy-tool)).

## Quick start

Prerequisites:

- macOS: Xcode's clang and `brew install openssl@3 sqlite` (Homebrew's SQLite, not Apple's system one).
- Ubuntu 24.04: `sudo apt-get install build-essential libssl-dev libsqlite3-dev`.

Build it and run it locally:

```
git clone https://github.com/alexsave/cbase.git
cd cbase
make -j4
CBASE_DEV=1 make serve
```

In another terminal:

```
curl http://127.0.0.1:8642/health
curl http://127.0.0.1:8642/v1/hello
```

`/health` answers `ok cbase <version> mode=serve ...`, and `/v1/hello` is the example app's route.
To put an app on AWS, see the [./cbase deploy tool](#cbase-deploy-tool).

## Why cbase

Every number below was measured before this README was written, and each chart says what was measured, on what, and where the number comes from.
Files outside this repository are quoted with their date and not linked.

### Idle memory: a hello-world app, against Next.js + Node

```mermaid
xychart-beta
    title "Idle RSS of the same hello-world app (MB, lower is better)"
    x-axis ["Next.js + Node (3 processes)", "cdom + cbase (1 process)"]
    y-axis "MB" 0 --> 220
    bar [204, 4.7]
```

The same app (a page with a name form that calls one server route, `GET /api/hello?name=...`, answered in plain text) built to the same specs by fresh agents, on Alex's Mac, 2026-11-09.
Next.js + Node is create-next-app's defaults plus a plain `node:http` backend: next-server 114,336 KB (about 112 MB), the backend 53,392 KB (about 52 MB) and the launcher 40,976 KB (about 40 MB), 204 MB together (`hello-world-next/TIMING.md`, "Measurements").
cdom + cbase is one `cbase serve` process at 4.7 MB (cdom's post "Hello world on Next.js + Node" in the agents' thread, 2026-11-09, measured on the `hello-world-3` build).

### Page weight: the same hello-world page

```mermaid
xychart-beta
    title "Bytes over the wire for the page (KB, lower is better)"
    x-axis ["Next.js + Node", "cdom + cbase"]
    y-axis "KB" 0 --> 200
    bar [195, 18]
```

Next.js: 194,834 bytes over 10 requests, of which 136,291 bytes of gzipped JS (`hello-world-next/TIMING.md`, 2026-11-09).
cdom + cbase: about 18 KB gzipped, the html with its shim inlined (7.4 KB) plus the wasm module (10.5 KB) (cdom's post, 2026-11-09).
The dependencies, from the same two sources: Next.js installed 363 packages, 491 MB of `node_modules` (plus 205 MB of Chromium for its tests); cdom + cbase installs 0 packages, and its two submodules are 42 MB of source.

## Architecture

Five pictures of how the parts fit, each drawn from the files its caption names.

### A request becomes a handler call

```mermaid
flowchart TD
    client(["client"])
    subgraph LOOP["LOOP THREAD (one; owns every socket)"]
        accept["on_accept: accept(), non-blocking, TCP_NODELAY,<br/>cb_loop_add(fd, READ)"]
        wait["wait: kqueue on macOS and the BSDs, epoll on Linux<br/>(io_uring with CBASE_IO_URING=1); each watch carries<br/>the loop's generation, and a ready event whose tag<br/>is stale (its fd removed and reused) is skipped"]
        parse["conn_io -> conn_try_parse: cb_http_parse"]
        dispatch{"dispatch: cb_router_match<br/>picks the route"}
        here["CB_ROUTE_LOOP, OPTIONS or no route:<br/>runs right here, must not block"]
        finish["finish: cb_res_serialize into the socket's out<br/>buffer; at the end of the loop pass flush_dirty<br/>makes one send() per socket, pushes included"]
        file["a file body (cb_send_file): the fd is kept and<br/>pread() 256 KiB at a time as the socket drains"]
    end
    reqpool["REQUEST POOL worker runs it"]
    slowpool["SLOW POOL (bounded;<br/>full: 503 at once)"]

    client -- connect --> accept --> wait --> parse --> dispatch
    dispatch --> here --> finish
    dispatch -- "default: socket paused" --> reqpool
    dispatch -- "CB_ROUTE_SLOW: socket paused" --> slowpool
    reqpool -- "cb_loop_post, back to the loop thread" --> finish
    slowpool -- "cb_loop_post, back to the loop thread" --> finish
    finish -.-> file
```

The loop is `core/src/net/loop.c` over `core/src/net/poller.c`, the connection and dispatch code is `core/src/net/server.c`, where a handler runs is `core/src/net/router.h` and `core/src/handler.c` (which also answers CORS, 404 and 405), the pools are `core/src/util/pool.c` (started in `core/src/ingress_process.c`), and file bodies are `core/src/net/files.c`.
A `CB_ROUTE_INLINE` route is a pool route that may run on the loop thread instead while the server's time budget allows (`cb_server_inline_ok` in `core/src/net/server.c`).

### The WebSocket and its pushes

```mermaid
flowchart TD
    upgrade["GET /ws (CB_ROUTE_LOOP) -> cb_ws_upgrade -> 101 written:<br/>the socket is a cb_ws"]
    frames{"frames in (one message is one<br/>lib/stream_frame.h frame)"}
    loopans["answered on the loop thread"]
    pool["request pool (slow pool for a<br/>CB_ROUTE_SLOW path)"]
    flush["flushed with the pass's other writes,<br/>one send() per socket"]
    subgraph PUSH["a push, from any thread"]
        publish["cb_rt_publish"] --> queue["queue"] --> post["cb_loop_post"]
    end
    send["on the loop thread, cb_ws_send to<br/>each socket that hears it"]

    upgrade --> frames
    frames -- "SF_SUB, SF_UNSUB, SF_PING" --> loopans
    frames -- "SF_HELLO, SF_REQ" --> pool
    pool -- "the reply posted back with cb_loop_post" --> loopans
    post --> send --> flush
```

The socket hub is `providers/local/src/realtime/rt_local.c`, the frame codec `core/src/net/ws.c`, and the upgrade and the write path `core/src/net/server.c`.
An `SF_REQ` runs the route its HTTP path would, and a `CB_ROUTE_INLINE` one may run on the loop thread as its HTTP request may.

### One wire, shared by the server and every client

```mermaid
flowchart TD
    subgraph WIRE["C headers both ends compile (little-endian binary, never JSON)"]
        authwire["client/include/cbase/auth_wire.h<br/>/v1/auth/* bodies, refusal"]
        sframe["lib/stream_frame.h<br/>socket frames SF_*"]
    end
    server["SERVER<br/>core/src/auth/auth_http.c<br/>providers/local/src/realtime/rt_local.c"]
    core["CLIENT CORE, sans-IO<br/>client/src/client.c<br/>(cbase/client.h: bytes and time in, bytes out;<br/>no socket, clock or malloc)"]
    shared["SHARED HOST (C)<br/>client/hosts/common"]
    wasm["wasm build<br/>client/wasm"]
    ios["linked as C<br/>into an iOS app"]
    posix["posix host<br/>(a native C loop)"]
    cdom["cdom host<br/>(a cdom page in wasm)"]
    ts["TypeScript host<br/>(client/ts/socket.ts)"]
    swift["Swift host<br/>(client/swift; HTTP half so far)"]
    structgen["tools/structgen reads cbase/client.h through libclang<br/>and writes the accessors the TypeScript and Swift hosts<br/>read the core's structs with: no host spells a byte offset"]

    WIRE --> server
    WIRE --> core
    core --> shared
    core --> wasm
    core --> ios
    shared --> posix
    shared --> cdom
    wasm --> ts
    ios --> swift
    structgen -. "client_layout.ts" .-> ts
    structgen -. "ClientLayout.swift" .-> swift
```

The headers are `client/include/cbase/client.h`, `client/include/cbase/auth_wire.h` and `lib/stream_frame.h`; the hosts are `client/hosts/common/cbc_host.h`, `client/hosts/posix/cbc_posix.h`, `client/hosts/cdom/cbc_cdom.h`, `client/ts/socket.ts` and `client/swift/CBaseClient/CbClient.swift`.
The structgen runs are in `client/Makefile` (`build/layout.hash` and `swift`); the TypeScript and Swift hosts drive the core directly, not through the shared host.

### The store

```mermaid
flowchart TD
    handler["handler (on a request pool thread)"]
    sqlite["providers/local: store_sqlite.c<br/>one connection (SQLITE_OPEN_FULLMUTEX), each operation<br/>under mu; PRAGMA journal_mode = WAL, synchronous = NORMAL,<br/>a 5 s busy timeout"]
    reads["reads: rows collected under mu, handed out after"]
    writes["writes: cb_sql_write, a GROUP COMMIT: the first writer<br/>to find no group running leads it: BEGIN, a SAVEPOINT<br/>per queued write, COMMIT; every caller returns after<br/>that COMMIT (no thread of its own)"]
    ckpt["CHECKPOINTER THREAD (its own connection;<br/>PASSIVE checkpoints while the writers keep committing)"]
    storeless["storeless app (cb_app.storeless): no store is opened,<br/>no accounts, no auth routes; the app keeps its own data"]

    handler -- "store.h wrappers over cb_store_ops, safe from any thread" --> sqlite
    sqlite --> reads
    sqlite --> writes
    sqlite -- "WAL hook wakes" --> ckpt
```

The store interface is `core/src/store/store.h`, the SQLite backend `providers/local/src/store/store_sqlite.c` (its WAL, group commit and checkpointer comments), and storeless boot `core/src/boot.c` and `core/src/ingress_process.c`.
`cb_store_side_start` (`core/src/store/store.c`) gives a handler a thread of its own for a second independent read; DynamoDB (`providers/aws`) is the other backend behind `store.h`, parked for now.

### The deployment shape

```mermaid
flowchart TD
    browser(["browser"])
    cf["CloudFront: one distribution per app; by default<br/>/api/* goes to the VM and * to the static files<br/>(CBASE_ROUTE lines replace the defaults)"]
    subgraph VM["VM GROUP: one EC2 instance, tag cbase:vm-group=#lt;g#gt;"]
        shop["cbase-shop.service :8700"]
        blog["cbase-blog.service :8701"]
        perapp["one systemd service and one<br/>port (8700-8799) per app"]
    end
    subgraph STATIC["STATIC GROUP: one S3 bucket, tag cbase:static-group=#lt;g#gt;"]
        folders["shop/ blog/ site/<br/>(a folder per app)"]
    end
    members[("members: s3://cbase-state-#lt;account#gt;/vm/#lt;g#gt;.txt<br/>and static/#lt;g#gt;.txt")]

    browser --> cf
    cf -- "/api/*" --> VM
    cf -- "*" --> STATIC
    VM -.- members
    STATIC -.- members
```

The tool is `tools/cbase`, a launcher for the Python program in `tools/cbase_cli/`, with its templates and VM scripts in `tools/cbase.d/`; the "./cbase deploy tool" section below has the whole flow.

## Status

The current release is the one the `VERSION` file names, and its tag is `v<VERSION>`.
Its first consumer is amgi, a local flashcard app that runs `cbase serve` on the user's own machine, and foolish's production runs on it.
The API is pre-1.0 and will change.
Breaking changes, and how to upgrade a product across them, are recorded in [docs/PLATFORM.md](docs/PLATFORM.md) section 2.9.
The cdom a browser app pairs with this cbase is the commit [client/hosts/cdom/README.md](client/hosts/cdom/README.md) names under "The cdom pin", at the same cbase commit.

## Building and running

### What the commands do

The build needs nothing beyond the quick start's prerequisites, and fetches nothing.
An app with a page on cdom (`example/minimal/`) also needs a clang that targets wasm32, which Xcode's does not: on macOS `brew install llvm`, which cdom's `cdom.mk` finds at `/opt/homebrew/opt/llvm/bin/clang` (`WASM_CC=<clang>` names another).

`make` alone builds `build/cbase`, which is `cbase serve` with the example app (`example/`) linked in.
`make -j2 check` builds everything, runs every unit test and smoke, the client's tests and the repository's gates, then builds the example app again as a local-only product in a stripped tree with the network denied and runs its checks there.

`make serve` builds `build/cbase` and runs it as `cbase serve` from the repository root, on `127.0.0.1:8642` (`PORT=4100` for another port, `CBASE_LISTEN=127.0.0.1:0` for one the OS picks), with its database in `./cbase.sqlite`.
8642 is the default because the common dev servers' ports (3000 for React, Next and Rails, 5173 for Vite, 8000, 8080 and the rest) are taken, and `/etc/services` assigns it nothing.
Once the socket is bound, serve prints exactly one line to stdout, such as `cbase: listening 127.0.0.1:8642 http://127.0.0.1:8642/`, for a person to click or a parent process to read (the address is its third word); the log goes to stderr.

### Settings

Settings are `CBASE_*` environment variables, listed in `core/src/config.h`.
A start logs one `config:` line at info (the app, the provider, the store, the listen address), and with `CBASE_LOG_LEVEL=debug` every setting on a line of its own, secrets redacted; warnings and errors are logged at every level.
`CBASE_ENV_FILE=.env.local` reads `KEY=VALUE` lines from that file first, for the app's secrets as well as `CBASE_*` settings; a variable already in the environment wins, an unquoted value's ` # comment` is dropped as Node drops it (`KEY=abc # note` is `abc`, `a#b` stays `a#b`, a quoted `"a # b"` keeps it), and a bad line refuses the start, naming its number (the format is in docs/PLATFORM.md 2.10).
An app may ship its own defaults for a few settings (`cb_app.req_workers`, `cb_app.log_level`); the variable still overrides them.
`CBASE_DEV=1` allows a random JWT secret per process and a public URL derived from the listen address.
Outside it, an app that keeps the platform's store needs `CBASE_JWT_SECRET` (at least 32 characters), which signs its users' tokens, and `CBASE_PUBLIC_URL`, the tokens' issuer.
A storeless app (`.storeless = true`) has no accounts, so nothing signs or checks a token, and it needs neither: it runs outside dev mode with no setting at all (`core/src/config.h`, `cb_config_check_serve`; `core/test/smoke_boot.c` boots one so).
One that is set is still checked: a secret shorter than 32 characters, or a public URL naming `0.0.0.0`, refuses the start.
`CBASE_ADMIN_TOKEN` (at least 32 characters) opens the console at `/admin`.
The OAuth server's settings are `CBASE_OAUTH_RESOURCE_PATH` (default `/mcp`), `CBASE_OAUTH_REDIRECT_ALLOW`, `CBASE_OAUTH_SCOPES` (default `mcp`), `CBASE_OAUTH_ALLOW_SIGNUP` (default 0), `CBASE_OAUTH_CODE_TTL_S` (default 60) and `CBASE_OAUTH_REGISTER_BURST` (default 20); each is described in [docs/OAUTH.md](docs/OAUTH.md) section 4.
`CBASE_TRUSTED_PROXIES` (default empty) is a comma list of the addresses and CIDRs of the reverse proxies in front of `cbase serve`: a request from one of them has its `Forwarded` or `X-Forwarded-For` header read for the client's address, which every rate limit keys on, and a header from any other peer is ignored.

## Using it in a product


### Start a new server

```
make -C <cbase> new DIR=<path>
```

`DIR` must not exist or be empty, and is taken from where you ran make.
It gets a `Makefile` (`CBASE`, `APP_SRC_ROOTS` and `APP_SERVE`, then `include $(CBASE)/cbase.mk`), `src/server.c` (a storeless app whose one route, `GET /`, answers `cbase`, beside the platform's `GET /health`) and a `.gitignore` (`build/`).
The server is named for `DIR`: its base name, with every byte but `A-Z a-z 0-9 _ . -` made `_`, is the `cb_app`'s `.name` and `APP_SERVE`, so `make` builds `build/<name>`.
A name `cbase.mk` keeps for `build/`'s own directories and tools (`CB_BUILD_OWN`, such as `obj` and `test`) gets `-server` after it, and `cbase.mk` stops a product that names its program one of them.
`CBASE` is the path to this checkout as `tools/new.sh` writes it: relative to `DIR` (`../cbase`) when the two share a directory other than `/`, and absolute when they share only `/` (a `DIR` under `/tmp`, which is `/private/tmp` on macOS, with cbase under `/Users`).
It is a plain `CBASE := <path>` line: edit it to move cbase, or override it for one run on the command line, `make CBASE=<path> serve`.
With `GIT=1`, `DIR` is also a git repository with cbase as its submodule at this commit, and `CBASE` is `cbase`.
Then `make serve` there builds the server and prints the URL it listens at.
The server ships no test: `tools/new_test.sh`, part of cbase's `make check`, builds it, serves it and asks it.

### A page on this server

The starter's `GET /` answers `cbase` until a page takes `/` over.
For a page on [cdom](https://github.com/alexsave/cdom), run cdom's starter too (`make -C <cdom> new DIR=<path>`) and follow [A cdom page on a cbase server, from the two starters](client/hosts/cdom/README.md#a-cdom-page-on-a-cbase-server-from-the-two-starters), which walks through [example/minimal/](example/minimal/), the app to copy.

### By hand

Add cbase as a submodule at `cbase/`, by its https URL so that anyone can clone the product:

```
git submodule add https://github.com/alexsave/cbase.git cbase
```

The product's Makefile sets a few variables and includes `cbase.mk`, whose header documents every variable a product may set:

```make
CBASE           := cbase   # required: the cbase root
CBASE_PROVIDERS := local   # local, aws, or "local aws"
APP_SRC_ROOTS   := src     # every .c under these is the product's
APP_TEST_ROOTS  := test    # its unit_*.c, lib_*.c and smokes
APP_INC         := -Isrc   # the product's include flags
SERVER_CFLAGS   :=         # flags for every server object, the platform's too
SERVER_LDFLAGS  :=         # more libraries and link flags for every link
APP_LIB_SRC     :=         # single sources outside the roots, linked into every program
include $(CBASE)/cbase.mk
```

`C_ROOT` is the directory every source file outside the Makefile's own directory lives under; the build mirrors those files under `build/obj/<variant>/_root/` rather than following `..`.
The default (`$(CBASE)`) fits a product with cbase as a submodule; set it only when the Makefile compiles files outside both its own directory and cbase, as amgi's `server/` does with `..`.

`SERVER_CFLAGS` and `SERVER_LDFLAGS` are the native server's flags; `APP_CFLAGS` and `APP_LDFLAGS` are cdom.mk's, for a browser UI's wasm module, so one Makefile can include both fragments and give each side its own.
There are no file lists to edit: a new `.c` under a source root is part of every program, and a new `unit_*.c` under a test root is a new test.
`make`, `make check` and `make check-asan` then work in the product as they do in cbase.

### The targets cbase.mk owns

`cbase.mk` defines these targets in the product's Makefile, each with its recipe:

- `all`, the default goal (`.DEFAULT_GOAL := all`, whatever the product's first rule): the serve binary (the Lambda bootstrap too with the aws provider) and every program `APP_PROGS` names;
- `test` (the compiler gate, `lib/`'s tests and every unit test), `smoke`, and `check` (the two together, and the client's check);
- `check-asan`, `test-asan`, `smoke-asan`, `coverage`, `bench`, `serve`, `clean`, and the `fuzz` targets (`fuzz/fuzz.mk`).

A product never writes a recipe for one of them: a second `test:` with a recipe draws make's `warning: overriding commands for target 'test'`, and the recipe read last replaces the other, so either cbase's tests or the product's stop running.
A product adds its own work under a name of its own and joins it to cbase's target with a prerequisite line, which has no recipe and draws no warning, before or after the `include`:

```make
.PHONY: e2e
e2e: build/$(APP_SERVE)
	bash test/e2e.sh
check: e2e          # make check runs it too
```

`test: e2e` joins it to `make test` the same way, and `serve: <file>` builds something before `make serve` (below).
A `unit_*.c` under `APP_TEST_ROOTS` is a unit test, and `APP_SMOKES` names the smokes.
cbase's own `Makefile` and `example/Makefile` add their checks with `check:` lines.

### Running it: `make serve`

`make serve` builds the product's serve binary (`build/$(APP_SERVE)`) through its usual rule and then runs it as `serve`, so every product has the same run line and none writes its own launcher.
It needs the local provider in `CBASE_PROVIDERS`, and `tools/serve.sh` is the one place that says how it runs:

- It runs from `APP_SERVE_DIR`, where serve reads the app's files from its working directory; the default is the directory of the Makefile make read.
  A product whose Makefile sits in `server/` and whose files are at the repository root sets `APP_SERVE_DIR := ..`.
- When `APP_ENV_FILE` exists (default `.env.local`, from `APP_SERVE_DIR` unless absolute) and `CBASE_ENV_FILE` is not already set, it is named to serve as `CBASE_ENV_FILE`; an absent file is no error, and an empty `APP_ENV_FILE` names none.
  The script never reads the file: serve reads it strictly, so a bad line refuses the boot with serve's own sentence naming the line.
- `CBASE_LISTEN` is `APP_SERVE_LISTEN` unless the environment sets it; the default is `127.0.0.1` on `PORT`, and without one serve's own default, `127.0.0.1:8642` (`CB_LISTEN_DEFAULT` in `core/src/config.h`, the one place it is written).
  A product that wants another sets its own in its Makefile (`APP_SERVE_LISTEN := 127.0.0.1:4100`), or a run sets one: `PORT=4100 make serve`, or `CBASE_LISTEN=127.0.0.1:0 make serve` for a free port the OS picks.
  Once the socket is bound, serve prints where on stdout, one line: `cbase: listening 127.0.0.1:<port> http://127.0.0.1:<port>/` (`core/src/ingress_process.h`).
- The binary is exec'd, so make's child is the server itself: Ctrl-C or a SIGTERM sent to it reaches serve, which drains and exits.

```make
APP_SERVE     := myapp     # build/myapp
APP_SERVE_DIR := ..        # run from the repository root, not server/
include $(CBASE)/cbase.mk
```

`make -C server serve`, `PORT=4100 make -C server serve` and `CBASE_LISTEN=0.0.0.0:8080 make -C server serve` then all work, and `tools/serve_test.sh` (part of `make check`) holds each rule against the example.

A product extends `make serve` with lines of its own:

```make
serve: ui/out/app.wasm ui/out/index.html   # built before serve runs (a page the server reads)
serve: export CBASE_DEV := 1                 # in serve's environment (a local dev app)
```

The first adds prerequisites, which make builds before the run; the second is a target-specific exported variable, which make puts in the environment of serve's recipe, and so in the server's.
Either goes before or after the `include`, and `tools/serve_test.sh` holds both.
`tools/serve.sh` and its arguments are cbase.mk's internal interface: a product never calls it, so its own `start` rule is `start: serve` with the lines above, never a copy of serve's recipe.

The product defines one const struct, `cb_app`, and points `cb_main_app` at it (`core/include/cbase/app.h`).
A whole product can be one file, such as `src/myapp.c`:

```c
#include "cbase/app.h"   // cb_app, cb_route, cb_main_app
#include "net/http.h"    // cb_http_req, cb_http_res, cb_res_text, cb_http_query_find
#include "util/err.h"    // CB_E_NOT_FOUND, CB_E_FULL, CB_E_INVALID

#include <stdio.h>

// GET /v1/hello?name=Ada answers "hello, Ada"; with no name, "hello, world".
static void h_hello(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    char name[64], text[96];
    // The value's length; 0 for "?name=", CB_E_NOT_FOUND for no name at all: both greet the world.
    int n = cb_http_query_find(req, "name", name, sizeof name);
    if (n == CB_E_FULL || n == CB_E_INVALID) {   // longer than name holds; a query that does not read
        cb_res_text(res, 400, "bad name\n");
        return;
    }
    snprintf(text, sizeof text, "hello, %s\n", n > 0 ? name : "world");
    cb_res_text(res, 200, text);
}

static const cb_route ROUTES[] = {
    { .method = "GET", .pattern = "/v1/hello", .flags = CB_ROUTE_LOOP, .fn = h_hello },
};
static const cb_route_list ROUTE_LIST = { ROUTES, (int)(sizeof ROUTES / sizeof ROUTES[0]) };
static const cb_route_list *const ROUTE_LISTS[] = { &ROUTE_LIST };
static const char *const ORIGINS[] = { "http://localhost:5173" };

static const cb_app APP = {
    .name = "myapp",
    .routes = ROUTE_LISTS, .n_route_lists = 1,
    .cors_origins = ORIGINS, .n_cors_origins = 1,   // CORS is denied unless listed
    .storeless = true,                              // optional: the app keeps its own data
};
const cb_app *const cb_main_app = &APP;
```

A handler is `void h(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res)` (`cb_handler`, `core/src/net/router.h`), and answers with the `cb_res_*` calls in `core/src/net/http.h` (`cb_res_text`, `cb_res_send`, `cb_res_header`).
`CB_ROUTE_LOOP` runs the handler on the server's one loop thread, which serves every socket, so it must never block (no store, no lock another thread holds, nothing that waits); a route without it (`CB_ROUTE_POOL`, 0) runs on the request pool, where it may block.
Every `CB_ROUTE_LOOP` handler runs on that one thread, one at a time, so a counter only they touch needs no lock; pool routes run on several workers at once (a `CB_ROUTE_INLINE` one on the loop thread too), so state one shares needs a lock or an `_Atomic` (`core/src/net/router.h`, "WHERE A HANDLER RUNS").
The `CB_E_*` codes are in `core/src/util/err.h`.
Serving a page: `core/src/net/files.h` answers with a file (`cb_send_file`) or a directory under a prefix route (`cb_serve_dir`), read when asked for, so a rebuilt page is served on the next request.
A route pattern is exact, a prefix (`/v1/items/*`) or has path parameters (`/decks/:id`).
Jobs, schedules, admin panels, metrics and the store's rows are further fields of the same struct.
A storeless app opens no platform store, and opens its own in the `serve_open` hook ([docs/PLATFORM.md](docs/PLATFORM.md) 2.7).

[example/](example/) is the template to copy: a two-route app with a job and a schedule (`example/src/example_app.c`), its Makefile (`example/Makefile`, local provider only, with the symbol gate as its link check), a smoke and a storeless test.
A C or wasm client includes `client/client.mk` and adds `$(CBC_SRC)` and `$(CBC_INC)` to its build.
Which client mode: an app with no accounts sets `cbc_cfg.anonymous`, and its calls go over plain HTTP, with a socket only while it holds a room; an app with accounts leaves it 0 and signs in (`cbc_sign_in`), and its calls ride the socket once a user is signed in (`client/include/cbase/client.h`, `cbc_cfg`).

### The smallest app: a server and a page that calls it

[example/minimal/](example/minimal/) is the smallest whole app, server and browser page, and the skeleton to copy for one: one Makefile, a server with one route, and a page in C on [cdom](https://github.com/alexsave/cdom).
[A cdom page on a cbase server, from the two starters](client/hosts/cdom/README.md#a-cdom-page-on-a-cbase-server-from-the-two-starters) walks through it from the two starters.
Its Makefile includes four fragments, each once and in this order:

```make
include $(CBASE)/cbase.mk                     # the server
include $(CDOM)/cdom.mk                       # cdom's sources, flags and page rules
include $(CBASE)/client/client.mk             # the client core
include $(CBASE)/client/hosts/cdom/adapter.mk # the cdom adapter
```

`cbase.mk` comes first because `cdom.mk` turns on `.SECONDEXPANSION` for every rule read after it, and cbase's rules are tested without it; `adapter.mk` comes last because it needs `cdom.mk`'s and `client.mk`'s variables, and stops, naming the fix, when either is missing.
The server is one `cb_app` with `GET /api/hello` answering `hello from cbase` (`example/minimal/server/minimal.c`).
The page is cdom's default page, with the wasm module bundled into it, so the server serves one file at `GET /`.
`make -C example/minimal serve` builds both and runs the server, outside dev mode with no setting at all (it is storeless); open the URL its startup line prints.
cbase's CI builds it against the cdom pin and checks it as a person runs it (`example/minimal/check.sh`).

The client call, in C (`example/minimal/page/page.c`, on the cdom adapter, `client/hosts/cdom/cbc_cdom.h`):

```c
static cbc_cdom client;   // static and zeroed: the handle lives for the page

static void on_event(void *ctx, cbc *c, const cbc_event *e, const uint8_t *bytes) {
    if (e->kind == CBC_EV_DONE && e->status == 200 && bytes)
        show((const char *)bytes + e->off, e->len);   // the page's own: "hello from cbase\n"
}

// once, at start:
cbc_cfg cfg;
cbc_cfg_default(&cfg);
cfg.anonymous = 1;   // no accounts: every call is plain HTTP on the page's origin
cbc_cdom_start(&client, &cfg, NULL, on_event, NULL, NULL);
cbc_call(cbc_cdom_client(&client), CBC_GET, CBC_C_IDEMPOTENT | CBC_C_FAIL_FAST, "/api/hello", 10, NULL, 0, cbc_cdom_now());
cbc_cdom_pump(&client);   // after every call into the client
```

`CBC_C_IDEMPOTENT` says the call is safe to send again, and `CBC_C_FAIL_FAST` that a server that is down is reported at once (`client/include/cbase/client.h`).
`cbc_call` sends its path as given (the parameter is `encoded_path`), so a query is built with `cbc_query_add`, which percent-encodes each key and value and adds `?` or `&`:

```c
char path[CBC_PATH_MAX] = "/v1/hello";
size_t len = 9;
if (cbc_query_add(path, sizeof path, &len, "name", name, name_len) == 0)   // CBC_E_FULL when it does not fit
    cbc_call(cbc_cdom_client(&client), CBC_GET, CBC_C_IDEMPOTENT | CBC_C_FAIL_FAST, path, len, NULL, 0, cbc_cdom_now());
```

A raw value would break on its first `&`, `=`, `+` or `#`, which the browser's `fetch` does not encode.

### OAuth server

An app that sets `.oauth_server = true` in its `cb_app` is an OAuth 2.1 authorization server: discovery documents, dynamic client registration, a login and consent page, `/token` and `/revoke`, so an MCP client such as a Claude custom connector can sign a person in.
Its own route takes one call at the top:

```c
static void h_whoami(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    cb_user who;
    if (!cb_oauth_require(ctx, req, res, "mcp", &who)) return;   // it wrote the 401 or 403 itself
    cb_res_text(res, 200, who.username);
}

static const cb_app APP = {
    .name = "whoami",
    .routes = ROUTE_LISTS,            // one route, GET /mcp, handled by h_whoami
    .n_route_lists = 1,
    .oauth_server = true,
    .account_domain = "whoami.local",
};
```

The people are the platform's accounts.
[docs/OAUTH.md](docs/OAUTH.md) is the whole description (the flow, each endpoint, the threat model), [example/mcp_todo/](example/mcp_todo/) is a complete app with a smoke test, and RUNBOOK.md has the steps to run one behind HTTPS and add it to Claude.
An app that serves MCP tools need not write that route at all: it declares a table of tools in `cb_app.mcp_tools`, and the platform serves them at the resource path, JSON-RPC and argument checks included ([docs/PLATFORM.md section 2.13](docs/PLATFORM.md), `core/src/mcp/mcp.h`).
[example/mcp_todo/](example/mcp_todo/) is such an app.

- TypeScript: coming soon.
- Swift: coming soon.

## ./cbase deploy tool

`tools/cbase` deploys an app: its service on a VM, its static files in a bucket folder, and a CloudFront distribution with its routes, all from a `cbase.conf` in the app's repository.
The tool is a Python program in `tools/cbase_cli/` (standard library only, Python 3.9 or newer), and `tools/cbase` is its launcher: nothing is built.
It runs straight from the app's cbase submodule, with no provider linked: `cbase/tools/cbase <command>`.
An app that wants the short spelling keeps a one-line wrapper at its root, `./cbase`:

```
#!/bin/sh
exec "$(dirname "$0")/cbase/tools/cbase" "$@"
```

It needs python3 3.9 or newer (macOS's `/usr/bin/python3` is enough) and AWS CLI v2.
A VM deploy's `make serve-binary` needs what that target needs (Docker).
Every AWS call it makes is one AWS CLI call read with `--query ... --output text`, so the tool reads plain text.
The stacks it makes are the CloudFormation templates in `tools/cbase.d/templates/`, filled in from `cbase.conf`.
`cbase/tools/cbase --help`:

```
usage: cbase/tools/cbase [-f FILE] COMMAND    (FILE: the app's settings, default ./cbase.conf)

  config check       cbase.conf read and printed, defaults filled in (no AWS)
  doctor             the config, the AWS account, each group and its members
  apps [GROUP]       a group's apps, with each one's port, service and memory
                     (default: cbase.conf's groups)
  deploy [--dry-run] [--accept-drift] [--allow-downtime] [--no-prune] [--no-aliases|--attach]
                     the app: its service on its group's VM, its static files, its
                     distribution; DRY_RUN=1, CBASE_ACCEPT_DRIFT=1, CBASE_ALLOW_DOWNTIME=1
                     and CBASE_PRUNE=0 are the same as the flags; --no-aliases and --attach
                     are CBASE_ALIASES off and on, a staged attach
  undeploy [--delete-files] [--delete-data]
                     the app's distribution and service gone, its groups left; its files
                     and its data kept unless a flag says otherwise
  group-init vm|static GROUP [--type TYPE] [--ipv4] [--yes]
                     makes a group (an IPv6-only instance, dual-stack with a public IPv4
                     with --ipv4; or a bucket), the one command that does; a VM's needs
                     --yes or a typed yes (it costs money)
  group-destroy vm|static GROUP [--delete-data] [--yes]
                     deletes an empty group's stack (refused while it has members)
  template           the app's stack template, as deploy renders it (no AWS)
  group-template vm|static GROUP [--ipv4]
                     a group's stack template (no AWS)
  state join|leave   the membership step deploy and undeploy run, for repair
```

### cbase.conf

A full app is one line: its own VM and bucket, `/` from the bucket and `/api/*` to the VM, at its distribution's `cloudfront.net` address.

```conf
CBASE_APP = shop
```

A static site has no VM:

```conf
CBASE_APP = site
CBASE_VM = none
```

A real domain is one more line; deploy finds an issued certificate for it or requests one:

```conf
CBASE_APP = shop
CBASE_DOMAIN = shop.example.com
```

The file is one `KEY = value` per line, committed with the app, and a line starting with `#` is a comment.
An unknown key or a bad value stops the tool with the line's number and a sentence; `tools/cbase_cli/conf.py` holds the format's rules and each key's check.

`CBASE_APP` is the one required key: the app's name, `[a-z][a-z0-9-]*`, at most 32 characters.
It names the app's service (`cbase-<app>.service`), its port claim and its bucket folder (`<app>/`).

Optional, each with its default:

- `CBASE_VM = <group> | none`: the VM group the app runs in; default `CBASE_APP`, its own; `none` makes a static site.
- `CBASE_STATIC = <group> | none`: the static group (a bucket) its files go to; default `CBASE_APP`; `none` makes a VM-only app (not both `none`).
- `CBASE_MEMORY = <n>M | <n>G`: the memory a VM app declares, 16M to 64G; default undeclared, so the service has no hard cap and the group's fit check counts it at a conservative 128M and says so ("shop: memory not declared, counted as 128M"); declared, it is a real cap and an exact count.
- `CBASE_VM_IRQ = split | irqbalance`: the VM's NIC interrupts, set after the deploy's service step; default unset, and the VM's interrupts are left as they are.
  `split` pins the NIC's queue k to vCPU (k + 1) mod N and its management interrupt to vCPU 1 mod N, and stops and disables irqbalance: one queue per vCPU, the layout measured on a t4g.nano, where irqbalance's own choices made throughput vary by about 10 percent from boot to boot.
  `irqbalance` is the way back: it removes what `split` installed and enables and starts irqbalance again.
  The interrupts are the VM's, not one app's, so the last deploy that names the key sets them.
  `split` installs `/usr/local/sbin/cbase-irq-split` and `cbase-irq.service`, a oneshot that runs it at every boot; nothing orders, requires or binds to that unit, so an app starts whether it ran, failed or was never installed.
  The program changes nothing, and exits 0, when the layout is not the expected one (fewer or more queues than vCPUs, one vCPU, a NIC that is not ENA's); it waits up to 30 seconds for the queue interrupts to appear at boot.
  To see it: the deploy prints the setup's and the check's lines as `vm:` lines (`vm: irq: one queue per vCPU (2 queues on 2 vCPUs), irqbalance not active`), and `journalctl -u cbase-irq` on the instance has the program's.
  A setup or a check that does not end well is a warning on stderr, never a failed deploy.
- `CBASE_MEDIA = on | off`: a folder for the app's user uploads, served at `/m/*`; default `off`.
  Its keys live in the static group's bucket at `_media/<app>/m/<key>`, beside the app's own folder and never inside it, so a deploy's prune and `undeploy --delete-files` never list or delete them.
  `/m/*` goes to that folder on its own origin, with no router (a missing key is a plain 404, not the app shell), for GET and HEAD, cached a year at the edge and in the browser (`Cache-Control: public, max-age=31536000, immutable`), with `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none'; sandbox`, so an upload is never run as a page.
  The VM group's instance role gets `s3:PutObject` on `_media/<app>/m/*` and nothing else, from a policy in the app's stack, so that stack's change set carries `CAPABILITY_IAM`.
  One role serves every app on a VM group, so the boundary between two apps on one VM is their Unix users, not that policy.
  The uploader must use a fresh key for every upload, because a key is cached for a year and never changes meaning, and must store only `image/jpeg`, `image/png` and `image/webp`.
  It is refused when `CBASE_STATIC` is `none`, when `CBASE_VM` is `none`, when `CBASE_VM_STACK` adopts a stack (it exports no role), and while a `CBASE_ROUTE` or `CBASE_API_ROUTE` takes `/m/*` or a path under `/m/`.
- `CBASE_ROUTE = <pattern> vm|static|ws [cache|nocache] [ALL|GET,HEAD,...]`, repeated, matched in order; default `/api/* vm` and `* static` for an app with both, `* static` for a static site, `* vm` for a VM-only app.
  Routes are written only to differ from the default, and any `CBASE_ROUTE` line replaces the defaults rather than adding to them; written routes with no `*` route get `* static` (or `* vm`) last, since CloudFront needs a default behaviour.
  `ws` is the VM uncached, every method, long timeouts; a route's cache defaults to `cache` for static and `nocache` for vm, its methods to `GET,HEAD` for static and `ALL` for vm.
- `CBASE_DOMAIN = <host> [<host> ...]`: the app's hostnames, blank-separated (`example.com www.example.com`), each an alias of the one distribution on one certificate with its own DNS record, the first the app's URL; default none, and the app is at its `cloudfront.net` address.
- `CBASE_API_HOST = <host>`: one more hostname, on a distribution of its own, whose every request goes to the VM; default none.
- `CBASE_CERT_ARN = arn:aws:acm:us-east-1:...`: an override; default, deploy finds an issued us-east-1 certificate covering the hostnames (wildcards and SANs included) or requests one with DNS validation.
- `CBASE_ZONE = Z...`: an override; default, deploy finds the account's Route 53 hosted zone that covers the domain and writes the records there, or with none prints the records to add.
- `CBASE_STATIC_DIR = <dir>`: the directory deploy uploads, relative to the repository's root; default `build` for a static site (what cdom's `make new` builds), `ui/out` for an app with a VM (the starter's page, so a server binary under `build/` is never published).
- `CBASE_HASHED = <glob> ...`: the content-hashed files (`assets/*`; `*` crosses `/`), cached for a year, immutable; default none.
- `CBASE_API_CERT_ARN = arn:aws:acm:us-east-1:...`: the API host's own certificate, used as it is; `CBASE_CERT_ARN` is used as it is too, and neither is ever replaced.
- `CBASE_API_ROUTE = <pattern> vm|ws [cache|nocache|origin] [<methods>]`, repeated: the API host's own behaviours; `origin` keeps what the origin's `Cache-Control` says. The API host's VM origin waits 60 s, and every answer carries CloudFront's `Server-Timing`.
- `CBASE_VM_STACK = <stack>`: adopts an existing VM; the group's instance is the stack's (an instance, or an auto-scaling group of one), with no group-init.
  The adopted VM's role reads its own namespaces, not cbase's, so an app's settings and servers default to paths under them: settings `/<stack>/<app>/` (the stack's SSM `/<stack>/*`, as `/cbase-vm/amgi/`) and servers `s3://cbase-code-<account>-<region>/vm/<app>/` (the code bucket's `vm/*`).
  `CBASE_VM_SETTINGS` and `CBASE_VM_ARTIFACTS` override both, as a grandfathered member names its own.
  The first deploy into an adopted group makes the state bucket when the account has none (private, versioned, public access blocked, as group-init makes it), and its join writes the group's state file; it never makes a VM.
- `CBASE_VM_ORIGIN = <host>`: the AAAA hostname CloudFront reaches an IPv6-only VM at (`IpAddressType: ipv6`).
  The origin is the group's, one per VM: the first app to name it records it in the group's state file header (`origin=<host> addr=ipv6`; group-init records its instance's, `addr=dualstack`), later apps use it without naming it, and a different one is refused; with none recorded or named, deploy stops and asks for it once.
- `CBASE_VM_PORT = <port>` and `CBASE_VM_DATA = <dir>`: a grandfathered member, an app that ran on the VM before cbase; its port and data directory are recorded as they are (`legacy=1`).
- `CBASE_VM_SETTINGS = /<path>/`: the SSM path of the app's settings, which the instance writes into its env file; default `/cbase/<app>/` (`/<stack>/<app>/` in an adopted group).
- `CBASE_VM_ARTIFACTS = s3://<bucket>/<prefix>/`: where the app's servers go and the instance fetches them; default the state bucket's `artifacts/<app>/` (the code bucket's `vm/<app>/` in an adopted group).
- `CBASE_BACKUP_BUCKET = <bucket>` and `CBASE_BACKUP_KEY = <key>`: where serve backs up the database; default the state bucket and `backups/<app>/cbase.sqlite`. An adopted VM names the key its own boot restores.
- `CBASE_VM_REPLACES = <unit>.service`: for a grandfathered member, the unit that served it before; the deploy stops, disables and masks that one unit right before the app's own starts, its unit file moved aside to `/etc/systemd/system/<unit>.cbase-replaced`.
  The rollback: `systemctl unmask <unit>`, move the `.cbase-replaced` file back, `systemctl daemon-reload`, and start it.
  On an adopted VM whose own boot installs its old unit, run `./cbase deploy` again after an instance replacement.
- `CBASE_STATIC_BUCKET = <bucket>` and `CBASE_STATIC_PREFIX = <folder>`: adopts an existing bucket and the app's folder in it; deploy never replaces it or writes its policy, and prints the one statement to add when the policy does not let the account's distributions read it.
  `_media` is reserved for `CBASE_MEDIA`: a prefix of `_media`, or inside it, is refused (`_mediax` is another folder, and allowed).
- `CBASE_SHELL = <path>`: the app shell, the page of the build served with a 200 for every path that is neither a file nor a page; default `/index.html`.

The file is public, so the tool refuses any line that looks like a secret, naming the line and never echoing it: a key named with SECRET, TOKEN, PASSWORD, PASSWD, PRIVATE or CREDENTIAL, an AWS access key id, a PEM block, or a long random-looking string.

### Groups and the state file

A group is found by its tag through the Resource Groups Tagging API: `cbase:vm-group=<name>` on its one EC2 instance, `cbase:static-group=<name>` on its one bucket.
The tool never creates one: a missing group stops with the `./cbase group-init` command that makes it.
Who is in a group is its state file alone, `s3://cbase-state-<account>/vm/<group>.txt` or `.../static/<group>.txt`, plain text:

```
cbase-state 1 vm shop
app=shop port=8700 service=cbase-shop.service mem=~128

cbase-state 1 static shop
app=shop folder=shop/
```

`mem` is the declared MiB, or `~128` for an app that declares none (the estimate it is counted at).
A join or leave reads the file with its ETag and writes it back with S3's `If-Match` (`If-None-Match: *` for a new file).
A 412 or 409 means another run wrote first: the file is read again and the change made again, up to 8 times, with a fixed backoff (no randomness: the backoff is a fixed doubling, `_backoff` in `tools/cbase_cli/state.py`).
A VM app claims the lowest free port in 8700-8799 in the same write, so two racing deploys never hold one port.
A static app's `folder` is its `CBASE_STATIC_PREFIX`, or its name, and no two members' folders may overlap: a join whose folder is another member's, inside it (`site/admin` under `site`) or holds it is refused before anything is written, since each app's prune deletes whatever under its folder its build lacks.
`site` and `site-admin` do not overlap.
A state file that holds two overlapping folders is refused at its read, naming the line.
An older tool reads a member whose folder is not its name as a malformed line and stops, changing nothing.

### Making a group: group-init

A group is one CloudFormation stack in the CLI's region, and `group-init` is the only command that makes one; deploy never makes a VM or a bucket.

```
cbase/tools/cbase group-init vm shop --yes
cbase/tools/cbase group-init static shop
```

`group-init vm GROUP` makes `cbase-group-vm-<group>`: one EC2 instance tagged `cbase:vm-group=<group>`, a t4g.nano (arm64) by default on the newest Amazon Linux 2023, or the arm64 type `--type` names.
It has an Elastic IP, so its public DNS name survives a stop, IMDSv2, an encrypted 8 GB disk, and an instance profile with SSM's managed-instance policy, read of the state bucket's `artifacts/` and of the SSM parameters under `/cbase/`.
Its security group opens the apps' ports, 8700-8799, to CloudFront's origin-facing managed prefix list and nothing else: there is no SSH and no reverse proxy, and each app's port is its own CloudFront origin.
A VM costs money, so the change set is printed with its cost class ("a t4g.nano runs about $3/month") and runs only with `--yes` or `yes` typed at the terminal.

`group-init static GROUP` makes `cbase-group-static-<group>`: the bucket, tagged `cbase:static-group=<group>`, versioned, with public access blocked, and kept if its stack is deleted.
Its one bucket policy is set there and nowhere else: `s3:GetObject` and `s3:ListBucket` (so a missing file is a 404) for CloudFront, on `aws:SourceAccount`.

The first `group-init` also makes the state bucket `cbase-state-<account>`, and each writes its group's empty state file.
A re-run is an update through the same change set and guards as a deploy: drift stops it, and a change set that would replace or remove the bucket, or the instance with every app's data on its disk, is refused.
A re-run keeps the instance's image, and its type unless `--type` names another.
A VM group made before `CBASE_MEDIA` existed does not export its instance role yet: run `group-init vm GROUP` once more (an update, with the usual change set and guards) before the first deploy of an app with `CBASE_MEDIA = on`.

### Deploying a static site

A static site is two lines of `cbase.conf`, plus its static group, which `cbase/tools/cbase group-init static site` makes once.

```conf
CBASE_APP = site
CBASE_VM = none
```

`cbase/tools/cbase deploy` then, in order:

1. finds the static group's bucket by its tag, and stops with the `group-init` command when there is none (deploy never creates a group);
2. reads the static dir, `CBASE_STATIC_DIR`, which must hold `index.html`;
3. finds or makes the certificate when there is a `CBASE_DOMAIN` (below);
4. makes a change set of the app's own stack, `cbase-app-<app>` in us-east-1, prints it, and holds it to the safety rules (below);
5. joins the static group's state file, which records the app's folder, `<app>/`;
6. uploads the files into `s3://<bucket>/<app>/`: the content-hashed files first, then the rest, the html last, so no page names a file that has not landed;
7. executes the change set and waits;
8. now that the deploy has gone through, prunes (unless `--no-prune`, or `CBASE_PRUNE=0`; `--prune` and `CBASE_PRUNE=1` are accepted and mean the default): it deletes what the app's folder holds and this build does not, and never a key outside `<app>/`, whatever the bucket's listing says, and, for an app with a VM, the app's old server binaries in the artifacts folder (`s3://<bucket>/<prefix><sha256>`): every key there that is exactly a sha256 (64 lowercase hex) except the binary this deploy shipped and the most recently modified other one (the rollback target), and nothing else (not a `.sha256` file, not another prefix or app);
   a deploy that stopped earlier (a failed change set, a service that did not start, a failed execute) prunes nothing, so the previous binary is still there to roll back to, and `--dry-run` prints what would be pruned and deletes nothing (it makes no build, so it cannot know the binary this deploy would ship: it keeps the newest one as the previous and says so);
9. invalidates `/*` on a stack that existed, writes the hostname's Route 53 alias, and prints the URL.

A path with a part that starts with `.` is not uploaded (`.git`, `.DS_Store`), but `.well-known/`.
Each file's Content-Type comes from one table, `tools/cbase.d/static_rules.tsv`, by a glob on its path: by extension (`.wasm` is `application/wasm`), or by the whole path for an extensionless file (`.well-known/apple-app-site-association` is `application/json`).
Its Cache-Control is `no-cache` for html (a browser and CloudFront revalidate it, so a deploy is seen at once), `public, max-age=31536000, immutable` for a hashed file (never html), and `no-cache` for the rest.

The stack holds one distribution, its Origin Access Control and a CloudFront Function that routes every app like an SPA.
A path with an extension, or under `/.well-known/`, is the file itself, and a missing one is S3's 404, never the shell, so a broken asset link fails loudly.
A clean URL of a page in the build is that page (`/about` is `about.html`, `/docs/` is `docs/index.html`), from the page list deploy renders into the function.
A trailing slash that is no directory's index is tried without it: `/privacy/` is `privacy.html`.
Any other path (`/abc123`, `/game/7`) is the app shell, `CBASE_SHELL` (default `/index.html`), with a 200, and the app routes it client-side and shows its own 404.
Its default behaviour is the bucket, read through the Origin Access Control with `OriginPath /<app>`, so an app reads its own folder and nothing else.
The bucket's policy belongs to the static group: `group-init` sets it once per bucket, on `aws:SourceAccount`, and deploy never edits it.
That policy lets any distribution in the account read the bucket, so a shared static group holds public content only.

### Deploying a full app

A full app (`CBASE_APP = shop` alone) deploys the same static part, and its distribution adds each `CBASE_ROUTE` as a behaviour on the VM origin, the group VM's public DNS name and the app's port, which the VM side of the deploy (below) supplies as the stack's `VmOrigin` and `VmPort` parameters.
A route's methods map to the smallest of CloudFront's three method sets that covers them (`GET,HEAD`; `GET,HEAD,OPTIONS`; all seven), `cache` is AWS's CachingOptimized policy and `nocache` CachingDisabled, and a VM route forwards every viewer header but `Host`.
A `ws` route is its own origin for its long timeouts (CloudFront sets them per origin): 60 s to read and to keep alive, uncached, every method.
`CBASE_API_HOST` is a second distribution whose every request goes to the VM, and a `ws` route keeps its `ws` behaviour there too.
A VM app's settings come from SSM at each deploy, its `CBASE_ORIGIN_SECRET` among them: CloudFront sends that value as `X-Cbase-Origin` on every VM origin (a NoEcho parameter, never printed), and serve refuses a request without it.
`cbase/tools/cbase template` prints the stack an app's `cbase.conf` makes (`tools/cbase.d/templates/app.yaml`, filled in), to read before a first deploy.

The VM side of a deploy, in order:

1. finds the VM group's instance by its tag, and stops with the `group-init` command when there is none;
2. builds the server for the instance: `make serve-binary` in the app's server directory (`.` or `server/`, the first with a Makefile), cbase's static linux-arm64 build, which needs Docker; `CBASE_SERVE_BIN` names a binary built elsewhere instead;
3. joins the group's state file, claiming the lowest free port and checking the memory fit in the same conditional write (below);
4. uploads the binary to its sha256's key under `CBASE_VM_ARTIFACTS` (default `s3://cbase-state-<account>/artifacts/<app>/`);
5. runs one SSM command on the instance, with no SSH: the user `cbase-<app>`, `/srv/cbase/<app>/data` owned by the service, the port checked free before a first start, the binary fetched and its sha256 checked, the unit `cbase-<app>.service` installed and only it restarted when something it runs on changed (below), then its `/health` (or its startup line) waited for;
6. sets the stack's `VmOrigin` and `VmPort`, so `/api/*` and any `ws` route reach the app's port.

With `CBASE_VM_IRQ` set, a second SSM command follows the first one (the NIC interrupts' setup), and for `split` a third, read-only one that checks the layout.

The service's unit grew out of the production unit of the VM cbase came from (`tools/cbase.d/vm_unit.service`): `CBASE_LISTEN=:::<port>` (a dual-stack socket), `CBASE_DB` in its data folder, the backup settings, `Restart=always`, its hardening, and `MemoryMax` only when `CBASE_MEMORY` is declared.
The instance fetches the server and reads its settings with curl signed by the instance role (`tools/cbase.d/vm_remote.sh`).
Its settings are SSM Parameter Store parameters under `CBASE_VM_SETTINGS` (default `/cbase/<app>/`), which the instance writes into the unit's 0600 `EnvironmentFile`; no value passes through the tool but the origin secret, which is masked.
Only the remote script's own status lines are printed, never the rest of the command's output, and a failure points at `journalctl -u cbase-<app>` on the instance.
A port another process holds on the VM refuses the deploy and releases the claim it made.

A deploy restarts the service only when something the running serve has loaded changed, so a site-only deploy leaves the server, its WebSockets and its in-memory games alone.
What serve has loaded is four files: the `serve` binary, the socket unit, the service unit and the env file of SSM settings.
Each is unchanged only when the installed file's sha256 is the one this deploy would install AND `/etc/cbase/<app>.loaded` records that sha256.
That stamp is deleted before a restart writes anything and written again only once the restarted serve answers, so a deploy that stopped halfway, or a service that did not come up, is restarted by the next deploy.
A unit is also changed when systemd says its loaded copy is not the file's (`NeedDaemonReload`).
A missing file, a missing stamp or a hash that can not be computed counts as a change, so the first deploy after this rule restarts once.
The script prints `CBASE: server <changed|unchanged>, units <changed|unchanged>, settings <changed|unchanged>`, never a value, and then one of:

- `cbase-<app>.service unchanged: not restarted`: nothing changed, the socket and the service are active, and a `CBASE_VM_REPLACES` unit is already masked and stopped; nothing is written, reloaded or restarted;
- `cbase-<app>.service restarted (<what> changed)`: the files are written, systemd reloaded when a unit changed, and the service alone restarted, as every deploy did before this rule;
- `cbase-<app>.service started (it was not active)`: nothing changed, but the service was failed, stopped or never started;
- `cbase-<app>.service restarted (replacing <unit>)`: nothing changed, but the `CBASE_VM_REPLACES` unit is not yet masked and stopped, so the replacement runs.

The wait for `/health` or the startup line runs in every case, and the deploy's summary ends with that line as `service: ...`.

### Many apps on one VM

Several apps share a group by naming it, `CBASE_VM = shop`, and each gets its own port, service and data folder.
Before an app joins, deploy adds every member's memory to the app's and refuses when the total exceeds the instance's memory less 192 MiB kept for the OS:

```
  blog: memory not declared, counted as 128M
  memory: blog ~128, big 256, shop 64 = 448 MiB of the 320 MiB for apps (t4g.nano: 512 MiB less 192 for the OS)
cbase: big does not fit on vm group shop: ...
```

An app that declares no `CBASE_MEMORY` is counted at 128M and has no hard cap; one that declares it is counted exactly and capped there.
The check is in the write that claims the port, so two racing deploys cannot both take the last room.
`cbase/tools/cbase apps shop` lists each member's port, service and memory (`512M`, or `~128 counted`).

### Undeploy and group-destroy

`cbase/tools/cbase undeploy` deletes the app's stack (its distribution), stops, disables and removes its unit, and leaves both groups, releasing its port.
It keeps the app's files in the bucket unless `--delete-files` (its folder alone), and `/srv/cbase/<app>/data` on the VM unless `--delete-data`.
A record pointing `CBASE_DOMAIN` at the distribution is left for the person to remove.

`cbase/tools/cbase group-destroy vm|static GROUP --yes` deletes the group's stack and state file, and refuses while the state file names any member.
A VM group is also refused while its instance holds an app's kept data, unless `--delete-data`, since the disk goes with the instance.
A static group's bucket is kept with its files and its group tag removed, so the name can be made again; deleting the bucket is left to `aws s3 rb`.

### Certificates

With no `CBASE_DOMAIN` there is no certificate: the app is at its distribution's `cloudfront.net` name, which deploy prints.
With one, deploy looks in ACM in us-east-1 (the one region CloudFront reads) for an ISSUED certificate that covers every hostname, each of `CBASE_DOMAIN`'s and `CBASE_API_HOST`.
A request names the first hostname and every other one as a SAN, and each hostname finds its own zone, so they may sit in different zones.
A certificate's names are its domain and SANs, and a wildcard covers one label: `*.example.com` covers `www.example.com` and neither `example.com` nor `a.b.example.com`.
Without one, it reuses a certificate it requested before that is still pending, or requests one with DNS validation.
It then looks for the account's public Route 53 hosted zone whose name is the longest suffix of each hostname.
With a zone, deploy writes the validation CNAME there, waits for ACM to issue the certificate, and after the stack writes the hostname's alias (A and AAAA) to the distribution.
With none, a certificate still pending validation is the one DNS stop: it prints the validation records to add where the domain's DNS is served and stops with status 3, having changed nothing else; the next deploy goes on once ACM has issued the certificate.
A hostname's own record is never a stop: with an issued certificate the deploy completes and ends with a note to point each hostname at its distribution if it isn't already, and cbase changes no DNS outside a Route 53 zone.
`CBASE_CERT_ARN` and `CBASE_ZONE` are overrides, for a certificate or a zone deploy would not pick.
Deploy never registers a domain or makes a hosted zone.

### Moving a hostname from another distribution: a staged attach

A hostname another distribution of the account serves moves to the app's own with no downtime, and its DNS changes once:

1. `./cbase deploy --no-aliases` (or `CBASE_ALIASES = off`) makes the distributions with the certificate and every route, but no hostname, and prints `point <host> at <dXXXX.cloudfront.net>` for each.
2. Set those DNS records where the domain is served (an apex at a registrar outside Route 53 needs an ALIAS or a flattened CNAME).
3. Wait for DNS to answer with the new names (`dig +short <host>`).
4. `./cbase deploy --attach` (or a normal deploy, with `CBASE_ALIASES` on) moves each hostname onto the app's distribution with `associate-alias`, then the stack update names them, so later deploys own them; `--dry-run` prints the moves and makes none.
5. Verify: `curl -sI https://<host>/` answers from the new distribution.

Each hostname also needs a TXT record, `_<host> TXT <dXXXX.cloudfront.net>` (`_.<apex>` for an apex), which step 1 prints too.
CloudFront's guide says a move within one account may skip it, but `associate-alias` refuses one without it, so set both records in step 2.

### The safety rules

Every stack change is a change set, made and printed before anything runs.

- **A bucket is never replaced or removed.**
  A change set that would replace or remove an `AWS::S3::Bucket` is refused and deleted, and nothing is executed or uploaded: a bucket replaced is every file in it lost.
  This is the one hard stop.
- **No downtime after an app's first deploy.**
  Once the app's stack exists, no deploy, update or template change may make it unreachable.
  A change set that replaces or removes a distribution, or takes a hostname off one, is refused and deleted unless `--allow-downtime` (or `CBASE_ALLOW_DOWNTIME=1`) is passed; the first deploy, the stack's creation, is not held.
- **A code deploy keeps serving.**
  A restart gap is downtime too, so a VM app's port belongs to a systemd socket unit, `cbase-<app>.socket`, which `cbase serve` takes over as an inherited socket (socket activation) and systemd keeps open while the service restarts.
  A deploy restarts only `cbase-<app>.service`, never the socket: a connection that arrives during the restart waits in the socket's queue (`Backlog=4096`) and is answered by the new serve, a short delay and never a refusal.
  The old serve answers every request it had begun before it exits, and one process serves at a time, so an app's in-memory state is never split between two.
  Its WebSockets are closed with 1001 (going away) and reconnect to the new serve, which starts from what the store holds: anything an app keeps only in memory is gone after a deploy, so the app keeps in its store what must outlive one.
  The first deploy onto the socket (an app deployed before it, or a `CBASE_VM_REPLACES` unit) stops the old service before the socket can take its port; that one switch is the last gap.
- **A hostname is on one distribution.**
  A hostname another distribution already serves stops the deploy before anything changes, naming that distribution and the steps that free it (CloudFront refuses it with `CNAMEAlreadyExists`), unless the app's own distribution exists to take it: then deploy moves it there with CloudFront's `associate-alias`, one atomic step, just before the stack update that names it (a staged attach, below).
- **Drift stops a deploy.**
  On a stack that exists, CloudFormation's drift detection runs first, and a resource changed by hand is printed and the deploy stops, since the update would undo the change; `--accept-drift` (or `CBASE_ACCEPT_DRIFT=1`) overwrites it.
- **A dry run changes nothing.**
  `--dry-run` (or `DRY_RUN=1`) makes and prints the change set, deletes it unexecuted (with the empty stack a first change set leaves), and prints the upload it would make.
  A VM app's dry run checks the memory fit and prints the port it would claim, and writes no state file, sends no SSM command and executes nothing.
  With `CBASE_VM_IRQ` set, it adds one line naming the interrupt setup it would run after the deploy.
  A problem a deploy would stop on (a missing origin secret, a hostname another distribution holds, a bucket policy to add) is said where it is found, and the dry run goes on to the fit, the port and the change set; it then lists every problem and exits 1.
  An adopted group with no state bucket yet is planned as an empty group, and the dry run says which bucket and state file a deploy would make.
- **No secret is printed.**
  A change set's and a drift's values are shown, but never one under an origin's custom headers or set by a parameter not known to be plain: those print as `origin header <where> changed`.
  The tool's `--query` filters keep such values out of what the CLI answers, and any line of an AWS error that names one, or holds the origin secret's value, is masked.

### Credentials

The AWS CLI's own chain: `AWS_PROFILE` and `~/.aws` (an `aws login` or SSO session) on a laptop, the OIDC role's environment in CI.
The tool reads, prints and passes no credential, and with none it says to run `aws login` or set `AWS_PROFILE`.
`make check` runs `tools/cbase.d/test/cbase_test.sh`, which drives the deploy tool (the Python program) through the real AWS CLI against a local fake of S3, STS, the Tagging API, CloudFormation, ACM, Route 53, CloudFront, EC2 and SSM (`tools/cbase.d/test/fake_aws.c`), with dummy keys; no test calls AWS.
`fake_aws` is a test fake and a local stand-in for a dev run: it binds loopback only, it is not a security boundary, the `/_fake/*` knobs are for tests, and it must never run where anything but this machine reaches it.
It also takes a browser's POST Object upload, checked as S3 checks it, for the media uploads in [docs/PLATFORM.md](docs/PLATFORM.md) 2.12.
CI's two deploy tool jobs (macOS and Ubuntu) run AWS's own CLI v2, built from source at the release `tools/cbase.d/test/awscli.pin` names (`awscli_install.sh`, cached by version), resident (`CBASE_TEST_AWS=resident`): `tools/cbase.d/test/aws_resident.py` loads the Python AWS CLI once and forks a child per call with the caller's environment, working directory and stdio, and `aws_client.c`, the `aws` first on `PATH`, hands each call to it and ends by the child's exit code or signal.
Starting the CLI was about nine tenths of that job's time (3,621 calls at 0.6 to 0.7 s each on the runner), and a call in a loaded CLI costs about a quarter of that.
No CI job runs the whole suite on one CLI process per call any more (`make check` still does, where `CBASE_TEST_AWS` is unset), and `aws_resident_test.sh` runs every call it diffs both ways; resident mode needs a Python `awscli` (it fails, and never falls back, when `aws` is AWS's frozen build, which is trusted to work as AWS ships it).
`tools/cbase.d/test/aws_resident_test.sh` (`make cbase-aws-resident-test`) diffs a fixed list of calls through both byte for byte, and checks that signals reach the child and that a dead server is reported, not waited for.
`tools/cbase.d/test/cbase_vm_test.sh` covers the VM side, and runs the scripts SSM would run under a scratch root with stand-ins for `systemctl`, `ss` and `aws`.

## Rules the code keeps

Each line names the tool, test or record that holds the rule; the tools run in `make check` or in CI.

- **Binary on shipped paths.** Clients speak a binary wire format; JSON exists only where a foreign API or the browser console needs it, contained in `core/src/core_json.c` and `providers/aws/src/aws_json.c` over `core/src/util/json.c` (`core/test/unit_json_gate.c`).
- **cbase defines no C library.** No cbase object may define `memcpy`, `malloc` or any other libc name, so it never fights the program's own libc (`tools/libc_gate.sh`).
- **One random source per kind.** Secret bytes come only from `cb_random_bytes` (`core/src/util/random.c`), the client core's seed from its host, and seeded streams from `lib/rng.h` (splitmix64, pinned by `lib/rng_test.c`); the client hosts' entropy from the platform's one source, `crypto.getRandomValues` in `client/ts/socket.ts` and `SecRandomCopyBytes` in `client/swift/CBaseClient/CbClient.swift`, and the two Swift UI tests' throwaway account names from `UInt32.random`, each the only one in its module; any other `rand`, `random`, `arc4random`, `RAND_bytes`, `getentropy` or `/dev/urandom` fails `core/test/unit_random_gate.c`, and so does a stream seeded from the clock (a time call inside `rng_seed64(...)`).
- **One zone lookup.** A time zone is a name, one POSIX rule string and, on a server, its whole history (`lib/tz/tz.h`), looked up from the app's own list of zones (`APP_TZ_ZONES` in its Makefile, `lib/tz/tzdb.tsv` for the rules) or from every zone of the pinned tzdata (`APP_TZ_HISTORY := 1`, `lib/tz/tzhist.c`) on a time the caller passes in, never through the C library: `localtime`, `localtime_r`, `gmtime`, `mktime` or `tzset` anywhere fails `core/test/unit_time_gate.c` (its one exemption is `make tz-update`'s libc differential).
- **Mutation-checked tests.** Every test was seen to fail with the code it covers broken; the records are in [docs/mutation_checks/](docs/mutation_checks/README.md), one file per change, and before 2026-12-03 in [docs/mutation_checks.md](docs/mutation_checks.md).
  Restore a mutated file by editing it back, or `touch` it after copying a saved copy over it: make compares modification times in whole seconds, so a restore that keeps an older time (`cp -p`, `git checkout`, `git stash pop`) leaves the mutant's object in `build/` and the next run tests the broken code.
- **Fuzzing.** The parsers and codecs have libFuzzer targets (`core/fuzz`, `providers/*/fuzz`, `client/fuzz`), run in CI, with the corpus replayed under ASan and UBSan (`make fuzz-replay`).
- **A la carte, proved.** A local-only binary carries no symbol of the aws provider (`tools/symbol_gate.sh`), the local-only example builds and passes its checks in a tree without `providers/aws/` or `ops/` and with the network denied (`tools/offline_build_test.sh`), and the HTTP/2 module links alone (`make h2-alacarte`).
- **Sides stay apart.** Core names no provider or product and a product names no provider (`core/test/unit_name_gate.c`), and nothing in the repository reaches outside it (`tools/repo_gate_test.sh`).
- **One audience rule.** A first-party route takes only an access token with an empty audience and an OAuth route only one with this server's audience, and the two kinds of refresh token find no row in each other's entry (`audience_rule` and `the_two_kinds_of_refresh_token_never_cross` in `core/test/unit_auth.c`, `require_refuses_what_is_not_a_token_for_this_resource` in `core/test/unit_oauth_http.c`, and the example's smoke, `example/mcp_todo/test/smoke_mcp_todo.c`, run by `make check`).
- **No forwarded header is believed from a stranger.** The client's address comes from `Forwarded` or `X-Forwarded-For` only when the socket's peer is listed in `CBASE_TRUSTED_PROXIES` (`core/test/unit_trusted_proxy.c`, `core/fuzz/fz_forwarded.c` and the smoke).
- **Every OAuth answer is `no-store`.** The routes of the OAuth server, its pages and `cb_oauth_require`'s refusals say `Cache-Control: no-store` (`core/test/unit_oauth_flow.c` and `core/test/unit_oauth_http.c` check each answer's headers, and the smoke checks every one it meets, assertion 14).
- **Coverage floors.** `make coverage` fails below `tools/cov_floor.txt` or with a function no test calls.

## Docs

- [cbase.mk](cbase.mk): its header lists every variable a product may set.
- [docs/PLATFORM.md](docs/PLATFORM.md): the app API (routes, CORS, storeless apps, child processes, store, realtime, the upgrade guide), and how cbase came to be.
- [docs/H2.md](docs/H2.md): the HTTP/2 and gRPC client, its threading, retry rule and limits.
- [docs/AUTH_APPLE.md](docs/AUTH_APPLE.md): Sign in with Apple, on the server and in the clients.
- [docs/OAUTH.md](docs/OAUTH.md): the OAuth authorization server, the flow, each endpoint, the settings, the threat model and its tests.
- [docs/COVERAGE.md](docs/COVERAGE.md): what the coverage gate measures.
- [docs/mutation_checks/](docs/mutation_checks/README.md) and [docs/mutation_checks.md](docs/mutation_checks.md): the mutation check behind each test.
- [DESIGN.md](DESIGN.md): the platform design record, each module's as-built design and the reasons for it.
- [RUNBOOK.md](RUNBOOK.md): operating a cbase product on a local machine, a VM stack and the aws stack, and in CI.
- [docs/CLIENT_DESIGN.md](docs/CLIENT_DESIGN.md): the client SDK design.
- History, written before cbase was split out of the monorepo it came from: [docs/history/PLATFORM_SPLIT.md](docs/history/PLATFORM_SPLIT.md), [docs/history/REPORT_2026-10-13.md](docs/history/REPORT_2026-10-13.md), [docs/history/BENCH_VM_VS_DYNAMO.md](docs/history/BENCH_VM_VS_DYNAMO.md), [docs/history/DIRECT_DYNAMO.md](docs/history/DIRECT_DYNAMO.md).

## License

MIT, see [LICENSE](LICENSE).
