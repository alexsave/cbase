// The connection state machine - see server.h.
#include "server.h"

#include "loop.h"
#include "router.h"
#include "handler.h"
#include "rate_limits.h"
#include "num_parse.h"
#include "util/clock.h"
#include "util/err.h"
#include "util/log.h"
#include "util/pool.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

enum { C_HTTP, C_BUSY, C_WS };

// A connection. A WebSocket is a connection in state C_WS, so cb_ws is this struct.
struct job;
struct cb_ws {
    cb_server *srv;
    int fd;
    uint64_t id;
    int state;
    bool dead;           // the socket failed while a handler was busy: free on completion
    bool close_after;    // close once `out` is written
    bool upgrade_after;  // become a WebSocket once `out` is written
    bool closing;        // a WebSocket CLOSE has been queued
    bool ping_sent;      // a WebSocket PING went out since the peer last sent anything
    bool buried;         // closed and on the server's grave list
    bool dirty;          // on the server's dirty list: frames queued, flushed at the end of the loop iteration
    bool sending;        // batched (io_uring): wbuf is with the kernel until sent() runs
    bool wblocked;       // batched: the socket was full; sent again once it is writable
    uint32_t send_tok;   // batched: the loop's token for the send in flight
    cb_buf in, out;
    cb_buf wbuf;         // batched: the bytes of the send in flight (out goes on taking new frames)
    cb_http_req *req;    // in flight only: &g_req for a handler that runs on the loop, the pool job's copy otherwise
    struct job *job;     // the pool job holding that copy (server free list), NULL when req is &g_req
    cb_http_res res;
    size_t req_len;      // bytes of `in` the current request occupies
    int64_t last_active;
    int64_t last_sent;   // the last time bytes left (a send took some), or the last sweep that found nothing owed: the stall clock
    int64_t started;     // first byte of the current request, 0 when none
    char peer[64];
    // WebSocket
    const cb_ws_handlers *h;
    void *ud;
    char *query;         // the upgrade request's query, kept for realtime
    char *viewer;        // the upgrade request's viewer key (rate_limits.h cb_viewer_key), kept for realtime
    cb_buf msg;          // a fragmented message being assembled
    int msg_op;          // its opcode, -1 when none
    struct cb_ws *next, *prev;   // every connection, for sweeps and shutdown
    struct cb_ws *park_next;     // the server's parked requests
    bool parked;                 // its request waits for cb_server_wake or its deadline (no thread holds it)
    char park_key[48];
    int64_t park_deadline;       // loop ms, set by the first park of a request
    // A FILE BODY being written (http.h cb_http_res file): the descriptor, taken from the response
    // once its head is queued, and the bytes still to send from `file_off`. -1 when none; while one
    // is, no next request is parsed, so a pipelined answer never lands inside the file's bytes.
    int file_fd;
    uint64_t file_off, file_left;
};
typedef struct cb_ws conn;

// The loop thread parses every request into this, and runs the loop-side handlers on it; a request that
// goes to the pool gets a heap copy for the time it is in flight (a connection no longer embeds 1.2 KB of it).
static cb_http_req g_req;
// recv lands here, on the loop thread, and only what a request has not finished is copied into the
// connection: an idle connection owns no read or write buffer at all.
static char g_rd[16384];

// An empty buffer is given back, not kept by its connection: to the server's spares (below).
static void buf_idle(conn *c, cb_buf *b);
// A buffer about to be written takes a spare when it has none.
static void buf_take(conn *c, cb_buf *b);

#define SPARE_KEEP 128              // spare buffers the server keeps
#define SPARE_MAX_CAP (32 * 1024)   // and the largest one it keeps

struct cb_server {
    cb_ctx *ctx;
    cb_server_opts o;
    int lfd;
    uint64_t next_id;
    conn *all;
    conn **dirty;                // connections with frames queued by cb_ws_send this iteration
    int ndirty, capdirty;
    struct job *free_jobs;       // loop thread only: jobs not in flight
    struct job_chunk *job_chunks;
    // Closed connections wait here until the next loop pass, so a callback
    // further up the stack that still holds one never touches freed memory.
    conn *grave;
    uint64_t reap_timer;
    int n;
    int busy;
    int64_t inline_off_until;   // loop ms: no inline dispatch before this (the valve tripped)
    int64_t inline_ran, inline_over, inline_tripped, inline_to_pool, inline_cpu_timed;
    int64_t inline_over_at[8];  // loop ms of the last runs over budget (a ring, inline_trips of it used)
    uint64_t inline_pass;       // the loop pass the next two count
    int inline_pass_runs;       // inline runs begun in it
    int64_t inline_pass_used;   // us its runs cost (THE PASS BUDGET)
    bool inline_confirm;        // the last run looked over its budget by the wall clock: time the next by CPU too
    int64_t refused;        // connections the cap turned away since the last log line
    int64_t refused_log_ms; // when that line was last written
    int reserve_fd;         // a spare fd (/dev/null) given up to accept and turn away one connection when the process is out of fds
    int64_t shed;           // accept failures (connections turned away for want of an fd among them) since the last log line
    int64_t shed_log_ms;    // when that line was last written
    bool draining;
    int64_t drain_deadline;
    uint64_t sweep_timer;
    int64_t last_sweep;          // loop ms of the previous sweep, 0 before the first
    conn *parked;                // requests waiting on a key (cb_server_wake)
    // Read and write buffers an idle connection gave back (loop thread only), for the next one
    // that reads or writes: an idle connection still owns no buffer, and a request or a push does
    // not malloc one and grow it from 64 bytes by reallocs each time.
    int      n_spare;
    uint8_t *spare[SPARE_KEEP];
    size_t   spare_cap[SPARE_KEEP];
    uint64_t wake_seq;           // bumped by every cb_server_wake: a handler that read before it must not park
    _Atomic int64_t sends;       // send() calls made (cb_server_sends)
    _Atomic int64_t sweeps;      // sweeps run (cb_server_sweeps)
};

static void conn_close(conn *c);
static void conn_try_parse(conn *c);
static void mark_dirty(conn *c);

static void buf_give(cb_server *s, cb_buf *b) {
    if (b->p && !b->oom && b->cap <= SPARE_MAX_CAP && s->n_spare < SPARE_KEEP) {
        s->spare[s->n_spare] = b->p;
        s->spare_cap[s->n_spare++] = b->cap;
        cb_buf_init(b);
    } else {
        cb_buf_free(b);
    }
}

static void buf_idle(conn *c, cb_buf *b) { if (b->len == 0) buf_give(c->srv, b); }

static void buf_take(conn *c, cb_buf *b) {
    cb_server *s = c->srv;
    if (b->p || b->oom || s->n_spare == 0) return;
    b->p = s->spare[--s->n_spare];
    b->cap = s->spare_cap[s->n_spare];
    b->len = 0;
    b->p[0] = 0;
}
static void conn_io(cb_loop *l, int fd, int ev, void *ud);
static void sweep(cb_loop *l, void *ud);
#define SWEEP_MS 1000   // the sweep timer's period

void cb_server_opts_default(cb_server_opts *o) {
    o->max_body = CB_HTTP_DEFAULT_BODY;
    o->idle_ms = 60000;
    o->head_ms = 15000;
    o->ws_idle_ms = 120000;
    o->stall_ms = 30000;
    o->ws_ping_ms = 30000;
    o->max_conns = 16384;
    o->backlog = 512;
    o->inline_budget_us = 2000;
    o->inline_trips = 3;
    o->inline_trip_window_ms = 1000;
    o->inline_off_ms = 5000;
    o->inline_pass_us = 4000;
}

static int set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return -1;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    return 0;
}

static cb_loop *loop_of(conn *c) { return c->srv->ctx->loop; }

// ---- writing -------------------------------------------------------------------

// BATCHED SENDS (a loop on io_uring, loop.h cb_loop_batches_sends): a connection's bytes are not
// written by send(2) where they are queued; flush only marks it dirty, and flush_dirty, last in the
// loop pass, hands every dirty connection's bytes to the loop, which gives them all to the kernel in
// the one system call of its next wait. The bytes in flight are the connection's wbuf (out is moved
// there), so a frame queued meanwhile never moves them; sent() takes the result back first thing
// after that wait. Without it (epoll, kqueue), flush writes at once.
static bool batching(conn *c) { return cb_loop_batches_sends(c->srv->ctx->loop); }

static void want(conn *c) {
    if (c->dead) return;
    int ev = 0;
    if (c->out.len && (!batching(c) || c->wblocked)) ev |= CB_EV_WRITE;
    if (c->state != C_BUSY && !c->close_after && !c->upgrade_after) ev |= CB_EV_READ;
    cb_loop_set(loop_of(c), c->fd, ev);
}

static void become_ws(conn *c);
static bool ws_frames(conn *c);

#define FILE_CHUNK (256u * 1024u)   // a file body is read into `out` this much at a time

// The next chunk of the file body into the empty `out`: 1 when queued, 0 when the file is all
// sent (its descriptor closed), -1 when it could not be read (the connection is closed: its
// Content-Length is already on the wire, and a short body is all a peer could be told).
static int file_refill(conn *c) {
    if (c->file_left == 0) {
        close(c->file_fd);
        c->file_fd = -1;
        return 0;
    }
    const size_t want_n = c->file_left < FILE_CHUNK ? (size_t)c->file_left : FILE_CHUNK;
    if (!cb_buf_reserve(&c->out, want_n)) { conn_close(c); return -1; }
    ssize_t r;
    do r = pread(c->file_fd, c->out.p + c->out.len, want_n, (off_t)c->file_off);
    while (r < 0 && errno == EINTR);
    if (r <= 0) {
        CB_WARN("net", "conn %llu: a file body could not be read at %llu (%s): closing it", (unsigned long long)c->id,
                (unsigned long long)c->file_off, r < 0 ? strerror(errno) : "it got shorter");
        conn_close(c);
        return -1;
    }
    c->out.len += (size_t)r;
    c->out.p[c->out.len] = 0;
    c->file_off += (uint64_t)r;
    c->file_left -= (uint64_t)r;
    return 1;
}

// `out` written as far as it goes: what the connection does next. false when it was closed.
static bool written(conn *c) {
    if (c->out.len == 0 && c->file_fd >= 0) {
        const int r = file_refill(c);
        if (r < 0) return false;
        if (r > 0) {
            // The next chunk: at once, or (batched) with this pass's sends.
            if (batching(c)) mark_dirty(c);
            want(c);
            return true;
        }
        // The file is all sent: a pipelined request that waited behind it is read now (below).
        if (c->in.len && !c->close_after && !c->upgrade_after) {
            want(c);
            conn_try_parse(c);
            return !c->buried;
        }
    }
    buf_idle(c, &c->out);
    if (c->out.len == 0) {
        if (c->close_after) { conn_close(c); return false; }
        if (c->upgrade_after) {
            become_ws(c);
            // Frames that arrived right behind the handshake.
            if (!c->dead && c->in.len && !ws_frames(c)) return false;
            if (c->dead) return false;
        }
    }
    want(c);
    return true;
}

// Writes what it can with send(2). Returns false when the connection was closed.
static bool flush_now(conn *c) {
    while (c->out.len) {
        // Counted before the call: a peer that has read what it sent may look at the count at once.
        atomic_fetch_add_explicit(&c->srv->sends, 1, memory_order_relaxed);
        ssize_t w = send(c->fd, c->out.p, c->out.len,
#ifdef MSG_NOSIGNAL
                         MSG_NOSIGNAL
#else
                         0
#endif
        );
        if (w < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            conn_close(c);
            return false;
        }
        cb_buf_consume(&c->out, (size_t)w);
        if (w > 0) c->last_sent = cb_loop_now(loop_of(c));
    }
    return written(c);
}

// Writes what is queued: at once, or (batched) with the loop's next wait. Returns false when the
// connection was closed.
static bool flush(conn *c) {
    if (!batching(c)) return flush_now(c);
    mark_dirty(c);
    return true;
}

static void sent(cb_loop *l, void *ud, long res);

// Batched: the connection's queued bytes to the loop (flush_dirty, last in the pass).
static void send_queued(conn *c) {
    if (c->sending) return;   // its result comes first after the wait, and marks it dirty again if needed
    if (c->wblocked) { want(c); return; }   // the socket is full: once it is writable (conn_io)
    if (!c->out.len) { written(c); return; }
    atomic_fetch_add_explicit(&c->srv->sends, 1, memory_order_relaxed);
    c->wbuf = c->out;
    cb_buf_init(&c->out);
    c->send_tok = cb_loop_send(loop_of(c), c->fd, c->wbuf.p, c->wbuf.len, sent, c);
    if (c->send_tok) { c->sending = true; return; }
    c->out = c->wbuf;   // the loop could not take it: send(2), now
    cb_buf_init(&c->wbuf);
    flush_now(c);
}

// Batched: a send's result, first thing after the wait that made it. The bytes not sent go back in
// front of whatever was queued since.
static void sent(cb_loop *l, void *ud, long res) {
    (void)l;
    conn *c = ud;
    c->sending = false;
    c->send_tok = 0;
    if (res < 0 && res != -EAGAIN && res != -EWOULDBLOCK && res != -EINTR) {
        buf_give(c->srv, &c->wbuf);
        if (!c->dead && !c->buried) conn_close(c);
        return;
    }
    if (res > 0) {
        cb_buf_consume(&c->wbuf, (size_t)res);
        c->last_sent = cb_loop_now(l);
    }
    if (c->wbuf.len) {
        if (c->out.len) cb_buf_append(&c->wbuf, c->out.p, c->out.len);
        buf_give(c->srv, &c->out);
        c->out = c->wbuf;
        cb_buf_init(&c->wbuf);
        c->wblocked = true;
        if (c->out.oom) { conn_close(c); return; }
        want(c);
        return;
    }
    buf_give(c->srv, &c->wbuf);
    if (c->dead || c->buried) return;
    if (c->out.len) mark_dirty(c);   // queued while this was in flight: with this pass's sends
    else written(c);
}

// ---- HTTP ----------------------------------------------------------------------

static void respond_now(conn *c, int status, const char *text) {
    cb_http_res res;
    cb_res_init(&res);
    cb_res_text(&res, status, text);
    cb_res_serialize(&res, false, &c->out);
    cb_res_free(&res);
    c->close_after = true;
    atomic_fetch_add_explicit(&c->srv->ctx->stats.requests, 1, memory_order_relaxed);
    if (status >= 500) atomic_fetch_add_explicit(&c->srv->ctx->stats.responses_5xx, 1, memory_order_relaxed);
}

// The handler has filled c->res: write it, and get ready for the next request.
// A pooled request: the job and the copy of the request the worker reads
// (~1.2 KB) are one block from a free list. Both ends run on the loop thread
// (dispatch takes one, finish and conn_free give it back), so the list has no
// lock; a block stays out of it from dispatch until the request is finished.
typedef struct job {
    struct job *next;
    cb_server *srv;
    conn *c;
    cb_http_req req;
    uint64_t wake_seq;           // s->wake_seq when the handler last started
    cb_pool *pool;               // where its handler runs: the slow pool for a CB_ROUTE_SLOW route, else the request pool
    const cb_route *route;       // its route (for a slow one's refusal), or NULL
} job;

#define JOB_CHUNK 32   // blocks allocated at once, and preallocated at start
typedef struct job_chunk {
    struct job_chunk *next;
    job j[JOB_CHUNK];
} job_chunk;

static bool jobs_grow(cb_server *s) {
    job_chunk *k = malloc(sizeof *k);
    if (!k) return false;
    k->next = s->job_chunks;
    s->job_chunks = k;
    for (int i = 0; i < JOB_CHUNK; i++) { k->j[i].next = s->free_jobs; s->free_jobs = &k->j[i]; }
    return true;
}

static job *job_get(cb_server *s) {
    if (!s->free_jobs && !jobs_grow(s)) return NULL;
    job *j = s->free_jobs;
    s->free_jobs = j->next;
    return j;
}

static void job_put(cb_server *s, job *j) { j->next = s->free_jobs; s->free_jobs = j; }

static void finish(conn *c) {
    cb_ctx *ctx = c->srv->ctx;
    bool keep = c->req->keep_alive && !c->res.close && !c->srv->draining;
    if (c->res.upgrade) keep = true;
    buf_take(c, &c->out);
    cb_res_serialize(&c->res, keep, &c->out);
    if (c->res.file && c->res.file_fd >= 0 && cb_res_bodied(c->res.status)) {
        // Its bytes follow the head, a chunk at a time as the socket takes them (written). A HEAD's
        // file body has no descriptor (net/files.c gives it the size alone), so none is sent for it.
        c->file_fd = c->res.file_fd;
        c->res.file_fd = -1;
        c->file_off = 0;
        c->file_left = c->res.file_len;
    }
    atomic_fetch_add_explicit(&ctx->stats.requests, 1, memory_order_relaxed);
    if (c->res.status >= 500) atomic_fetch_add_explicit(&ctx->stats.responses_5xx, 1, memory_order_relaxed);
    if (c->res.upgrade) {
        c->upgrade_after = true;
        c->h = c->res.ws_handlers;
        c->ud = c->res.ws_ud;
        c->query = strdup(c->req->query);
        char key[64];
        cb_viewer_key(ctx, c->req, key, sizeof key);
        c->viewer = strdup(key);
    } else if (!keep) {
        c->close_after = true;
    }
    cb_res_free(&c->res);
    cb_res_init(&c->res);
    if (c->job) { job_put(c->srv, c->job); c->job = NULL; }
    c->req = NULL;
    cb_buf_consume(&c->in, c->req_len);
    c->req_len = 0;
    buf_idle(c, &c->in);   // bytes of a pipelined next request keep it
    c->started = c->in.len ? cb_loop_now(loop_of(c)) : 0;
    c->state = C_HTTP;
    c->last_active = cb_loop_now(loop_of(c));
    // The answer goes out at the end of this loop pass (flush_dirty), with every push the pass
    // queued for the same socket: one send. It never leaves before the handler returned, so a
    // move's answer follows its journal record (written inside the handler). A close or an
    // upgrade changes the connection once `out` is written: those flush now.
    if (c->close_after || c->upgrade_after) { flush(c); return; }
    mark_dirty(c);
    want(c);   // reads again (a pooled request had paused them)
    if (c->in.len) conn_try_parse(c);   // a pipelined next request
}


static void job_run(void *ud);

// Hands the job to its pool (c is C_BUSY and counted in s->busy): true, or false with the
// request answered at once: the slow pool full (CB_E_FULL: the app's slow_full, or 503 "server
// busy"), or no pool to take it (503 "server is shutting down").
static bool submit(conn *c, job *j) {
    cb_server *s = j->srv;
    const int rc = j->pool ? cb_pool_submit(j->pool, job_run, j) : CB_E_STATE;
    if (rc == CB_OK) return true;
    s->busy--;
    c->state = C_HTTP;
    c->park_deadline = 0;
    if (rc == CB_E_FULL) cb_handle_slow_full(s->ctx, j->route, c->req, &c->res);
    else cb_router_error(&c->res, 503, "server is shutting down");
    finish(c);
    return false;
}

// The parked (or just woken) request's handler goes to its pool again.
static void resubmit(conn *c, job *j) {
    cb_server *s = j->srv;
    cb_res_free(&c->res);
    cb_res_init(&c->res);
    c->parked = false;
    c->state = C_BUSY;
    s->busy++;
    j->wake_seq = s->wake_seq;
    submit(c, j);
}

static void wake_conn(cb_server *s, conn *c, int64_t now) {
    for (conn **pp = &s->parked; *pp; pp = &(*pp)->park_next)
        if (*pp == c) { *pp = c->park_next; break; }
    c->park_next = NULL;
    if (now >= c->park_deadline) c->req->park_expired = true;
    resubmit(c, c->job);
}

void cb_server_wake(cb_server *s, const char *key) {
    s->wake_seq++;
    int64_t now = cb_loop_now(s->ctx->loop);
    for (conn *c = s->parked, *next; c; c = next) {
        next = c->park_next;
        if (strcmp(c->park_key, key) == 0) wake_conn(s, c, now);
    }
}

static void job_done(cb_loop *l, void *ud) {
    job *j = ud;
    cb_server *s = j->srv;
    conn *c = j->c;
    s->busy--;
    c->state = C_HTTP;
    if (c->dead) { conn_close(c); return; }
    if (c->res.park_ms > 0 && c->res.park_key[0] && !c->req->park_expired) {
        int64_t now = cb_loop_now(l);
        if (!c->park_deadline) c->park_deadline = now + c->res.park_ms;
        if (now < c->park_deadline) {
            if (s->wake_seq != j->wake_seq) { resubmit(c, j); return; }   // woken since it read: look again
            snprintf(c->park_key, sizeof c->park_key, "%s", c->res.park_key);
            cb_res_free(&c->res);
            cb_res_init(&c->res);
            c->parked = true;
            c->park_next = s->parked;
            s->parked = c;
            c->state = C_BUSY;   // reads stay paused; the request and job stay as they are
            return;
        }
        c->req->park_expired = true;   // time is up: the handler answers now
        resubmit(c, j);
        return;
    }
    c->park_deadline = 0;
    finish(c);
}

static void job_run(void *ud) {
    job *j = ud;
    conn *c = j->c;
    cb_handle(j->srv->ctx, c->req, &c->res);
    // The loop frees the connection only after this post runs, so `c` is stable.
    // If the loop has stopped (shutdown), cb_server_free reclaims the connection
    // and with it the job.
    (void)cb_loop_post(j->srv->ctx->loop, job_done, j);
}

// A CB_ROUTE_INLINE request runs on the loop thread only when ALL hold: inline is enabled; the
// valve is not tripped, or the route's home is the loop (CB_ROUTE_HOME: the valve guards the loop
// from routes that are inline only as an optimization, and a move sent to the pool is slower for
// everyone); and this loop pass has inline time left (inline_pass_us), so a burst of ready
// requests runs inline until the pass's budget is spent and the rest of it goes to the pool
// instead of starving the other sockets. Work on the pool does not stop it: a handler never waits
// on the loop thread (router.h CB_ROUTE_INLINE; one that would answers to_pool), a connection has
// one request in flight at a time, and the app orders its own commits (a lock per document). The route's
// own flag is the caller's to check (dispatch for HTTP, rt_local's pump for a socket's REQ).
bool cb_server_inline_ok(cb_server *s, const cb_route *r) {
    cb_ctx *ctx = s->ctx;
    if (s->o.inline_budget_us <= 0 || !ctx->req_pool) return false;
    if (!(r && (r->flags & CB_ROUTE_HOME)) && cb_loop_now(ctx->loop) < s->inline_off_until) return false;
    const uint64_t pass = cb_loop_pass(ctx->loop);
    if (pass != s->inline_pass) {
        s->inline_pass = pass;
        s->inline_pass_runs = 0;
        s->inline_pass_used = 0;
    }
    return s->inline_pass_used < s->o.inline_pass_us;
}

// THE VALVE'S CLOCKS. A run is timed by the monotonic clock (the vDSO: 30 ns, no system call).
// On a burstable instance the hypervisor takes a vCPU away for milliseconds when both are busy,
// and by that clock a 20 us handler then reads as 2.7 ms: three such holes in a second once
// tripped the valve and sent every move to the pool for 5 s (DESIGN.md "Serve's threads
// and its loop"). So a run over its budget by the wall clock is only a suspect: the
// next inline run is also timed by the thread's CPU clock (a real system call, 0.25 us), which
// stops while the vCPU is away, and only a run over its budget in CPU counts toward the valve. A
// handler that is truly slow is slow again on the next run; a hole is not. The thread CPU clock is
// read only after a suspect, so a human-pace move costs no system call for the valve.
//
// THE PASS BUDGET is the handlers' own CPU, never their wall time and never the loop's other work:
// a pass's first two runs cost their wall time within their budget (nothing as a suspect), and
// every run after them in the same pass is timed by the CPU clock too. A pass of one or two runs
// - human pace, where two players' moves sometimes share a pass - reads no CPU clock; a busy pass
// reads it twice a run after its second. (Measured on the rig at sat2:
// handler CPU sends 64 to 277 requests a run to the pool for want of pass time, move p99 20 ms;
// handler wall time 15 thousand, p99 30 ms; the loop's CPU since the second run 40 thousand, p99
// 32 ms.)
cb_inline_mark cb_server_inline_begin(cb_server *s) {
    const bool cpu = s->inline_confirm ||
                     (s->inline_pass == cb_loop_pass(s->ctx->loop) && s->inline_pass_runs > 1);
    return (cb_inline_mark){ cb_mono_us(), cpu ? cb_thread_cpu_us() : -1 };
}

// The valve: a run over its route's budget in CPU is over; inline_trips of them within
// inline_trip_window_ms (a held lock, a disk stall that persists: the handler's own CPU) turn
// inline dispatch off for inline_off_ms for every route but a CB_ROUTE_HOME one. One slow run alone
// does not: it is a hiccup, and the pass budget already bounds what a burst of them costs the
// other sockets.
void cb_server_inline_to_pool(cb_server *s) { s->inline_to_pool++; }

void cb_server_inline_done(cb_server *s, const cb_route *r, cb_inline_mark m) {
    const int64_t wall_us = cb_mono_us() - m.wall;
    const int64_t cpu_us = m.cpu >= 0 ? cb_thread_cpu_us() - m.cpu : -1;
    s->inline_cpu_timed += cpu_us >= 0;
    const int budget = r && r->inline_us > 0 ? r->inline_us : s->o.inline_budget_us;
    s->inline_ran++;
    s->inline_pass_runs++;
    s->inline_pass_used += cpu_us >= 0 ? cpu_us : wall_us <= budget ? wall_us : 0;
    // A suspect by the wall clock: the next run is measured by CPU as well. A run measured by CPU
    // and over its budget stays one (a slow handler is confirmed run after run).
    s->inline_confirm = cpu_us >= 0 ? cpu_us > budget : wall_us > budget;
    if (cpu_us <= budget) return;
    const int64_t took_us = cpu_us;
    const int64_t now = cb_loop_now(s->ctx->loop);
    int k = s->o.inline_trips;
    if (k < 1) k = 1;
    if (k > (int)(sizeof s->inline_over_at / sizeof s->inline_over_at[0])) k = (int)(sizeof s->inline_over_at / sizeof s->inline_over_at[0]);
    s->inline_over_at[s->inline_over++ % k] = now;
    // The k-th run over budget before this one is the oldest in the ring: within the window, they trip.
    if (s->inline_over < k || now - s->inline_over_at[s->inline_over % k] > s->o.inline_trip_window_ms) return;
    s->inline_tripped++;
    s->inline_off_until = now + s->o.inline_off_ms;
    if (s->inline_tripped == 1)
        CB_WARN("net", "%d inline requests over budget within %d ms (the last %lld us of CPU, budget %d): inline dispatch is off for %d ms",
                k, s->o.inline_trip_window_ms, (long long)took_us, budget, s->o.inline_off_ms);
}

int64_t cb_server_sweeps(const cb_server *s) { return atomic_load_explicit(&((cb_server *)s)->sweeps, memory_order_relaxed); }

int64_t cb_server_sends(const cb_server *s) { return atomic_load_explicit(&((cb_server *)s)->sends, memory_order_relaxed); }

void cb_server_inline_stats(const cb_server *s, cb_inline_stats *out) {
    out->ran = s->inline_ran;
    out->over = s->inline_over;
    out->tripped = s->inline_tripped;
    out->to_pool = s->inline_to_pool;
    out->cpu_timed = s->inline_cpu_timed;
}

static void dispatch(conn *c) {
    cb_server *s = c->srv;
    cb_ctx *ctx = s->ctx;
    cb_res_init(&c->res);
    c->req = &g_req;
    if (cb_handle_on_loop(ctx, c->req)) {
        cb_handle(ctx, c->req, &c->res);
        finish(c);
        return;
    }
    const cb_route *rr = cb_handle_route(ctx, c->req);
    const cb_route *ir = rr && (rr->flags & CB_ROUTE_INLINE) ? rr : NULL;
    if (ir && cb_server_inline_ok(s, ir)) {
        // Fast and the loop is free: no hand-off, no wake, no second post.
        const cb_inline_mark t0 = cb_server_inline_begin(s);
        cb_handle(ctx, c->req, &c->res);
        cb_server_inline_done(s, ir, t0);
        if (!c->res.to_pool) {
            finish(c);
            return;
        }
        // It would have waited (http.h to_pool): it did nothing, and runs again on the pool.
        s->inline_to_pool++;
        cb_res_free(&c->res);
        cb_res_init(&c->res);
    }
    job *j = job_get(s);
    if (!j) { cb_router_error(&c->res, 503, "out of memory"); finish(c); return; }
    j->req = g_req;
    c->req = &j->req;
    c->job = j;
    j->srv = s; j->c = c;
    j->wake_seq = s->wake_seq;
    // A slow route's handler never holds a request worker (router.h CB_ROUTE_SLOW): the fast routes
    // are never queued behind it. With no slow pool (none started) it runs where any other does.
    j->route = rr;
    j->pool = rr && (rr->flags & CB_ROUTE_SLOW) && ctx->slow_pool ? ctx->slow_pool : ctx->req_pool;
    c->park_deadline = 0;
    c->state = C_BUSY;
    s->busy++;
    want(c);
    submit(c, j);
}

// The body cap for the request at the head of c->in: its route's own max_body when the head is
// all there and its route declares one (router.h), else the server's max_body. The head is read
// for it only when some route declares one; else this is the server's cap, as it always was.
static size_t body_cap(const conn *c) {
    const cb_server *s = c->srv;
    const cb_router *rt = s->ctx ? s->ctx->router : NULL;
    const size_t dflt = (size_t)s->o.max_body;
    if (!cb_router_max_body(rt)) return dflt;
    cb_http_head h;
    if (cb_http_scan((const char *)c->in.p, c->in.len, &h) <= 0 || !h.path_len) return dflt;
    const cb_route *r = cb_router_match_n(rt, h.meth, h.path, h.path_len, NULL);
    return r && r->max_body ? r->max_body : dflt;
}

static void conn_try_parse(conn *c) {
    if (c->state != C_HTTP || c->close_after || c->upgrade_after || c->in.len == 0 || c->file_fd >= 0) return;
    // cb_http_parse wants a NUL-safe buffer; cb_buf always has one past len. A Content-Length
    // over the cap is -413 as soon as the head is in, before any of the body is read.
    int r = cb_http_parse((char *)c->in.p, c->in.len, body_cap(c), &g_req);
    if (r == CB_HTTP_MORE) {
        if (!c->started) c->started = cb_loop_now(loop_of(c));
        return;
    }
    if (r < 0) {
        respond_now(c, -r, cb_http_reason(-r));
        flush(c);
        return;
    }
    c->req_len = (size_t)r;
    g_req.stream_ok = true;   // a file body goes out from its descriptor (written)
    cb_strlcpy(g_req.peer, c->peer, sizeof g_req.peer);
    g_req.conn_id = c->id;
    dispatch(c);
}

// ---- WebSocket ------------------------------------------------------------------

static void become_ws(conn *c) {
    c->upgrade_after = false;
    c->state = C_WS;
    c->msg_op = -1;
    atomic_fetch_sub_explicit(&c->srv->ctx->stats.http_conns, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&c->srv->ctx->stats.ws_conns, 1, memory_order_relaxed);
    if (c->h && c->h->on_open) c->h->on_open(c, c->ud);
    free(c->query);   // read once, by on_open (cb_ws_query, cb_ws_viewer)
    c->query = NULL;
    free(c->viewer);
    c->viewer = NULL;
}

// Queues one frame. THE CAP ON WHAT A PEER OWES LIVES HERE, for every sender (an app's cb_ws_send, a
// PONG answering the peer's PING, the sweep's PING): a frame that would take what is queued past
// CB_WS_MAX_QUEUED closes the connection with 1008 and answers CB_E_FULL, so a client that sends
// PINGs and never reads cannot grow `out` without bound. A CLOSE is exempt: it is 2 bytes and is how
// the cap itself closes. CB_E_NOMEM: the buffer could not grow (the caller closes the connection).
static int queue_frame(conn *c, int opcode, const void *data, size_t len) {
    if (opcode != CB_WS_OP_CLOSE && c->out.len + c->wbuf.len + len > CB_WS_MAX_QUEUED) {
        CB_WARN("ws", "conn %llu owes %zu bytes: closing it", (unsigned long long)c->id, c->out.len);
        cb_ws_close(c, 1008);
        return CB_E_FULL;
    }
    uint8_t hdr[14];
    size_t hn = cb_ws_frame_header(hdr, true, opcode, len, NULL);
    buf_take(c, &c->out);
    cb_buf_append(&c->out, hdr, hn);
    cb_buf_append(&c->out, data, len);
    return c->out.oom ? CB_E_NOMEM : CB_OK;
}

int cb_ws_send(cb_ws *c, int opcode, const void *data, size_t len) {
    if (c->state != C_WS || c->closing || c->dead) return CB_E_STATE;
    int rc = queue_frame(c, opcode, data, len);
    if (rc == CB_OK) mark_dirty(c);
    return rc;
}

int cb_ws_send_text(cb_ws *c, const char *text, size_t len) { return cb_ws_send(c, CB_WS_OP_TEXT, text, len); }

void cb_ws_close(cb_ws *c, uint16_t code) {
    if (c->state != C_WS || c->closing || c->dead) return;
    uint8_t p[2] = { (uint8_t)(code >> 8), (uint8_t)code };
    queue_frame(c, CB_WS_OP_CLOSE, p, 2);
    c->closing = true;
    c->close_after = true;
    flush(c);
}

uint64_t cb_ws_id(const cb_ws *c) { return c->id; }
const char *cb_ws_query(const cb_ws *c) { return c->query ? c->query : ""; }
const char *cb_ws_viewer(const cb_ws *c) { return c->viewer ? c->viewer : ""; }

// Reads every whole frame in `in`. Returns false when the connection was closed.
static bool ws_frames(conn *c) {
    for (;;) {
        cb_ws_frame f;
        int n = cb_ws_frame_parse(c->in.p, c->in.len, CB_WS_MAX_MESSAGE, &f);
        if (n == 0) return c->out.len ? flush(c) : true;   // a PONG queued above goes out now
        if (n < 0 || !f.masked) {   // RFC 6455 5.1: a client frame must be masked
            cb_ws_close(c, 1002);
            return false;
        }
        uint8_t *payload = c->in.p + f.header_len;
        cb_ws_unmask(payload, (size_t)f.len, f.mask);
        if (f.opcode == CB_WS_OP_PING) {
            if (!c->closing) {
                int rc = queue_frame(c, CB_WS_OP_PONG, payload, (size_t)f.len);
                if (rc == CB_E_FULL) return false;   // queue_frame closed it with 1008
                if (rc != CB_OK) { conn_close(c); return false; }   // out of memory, as conn_io's
            }
        } else if (f.opcode == CB_WS_OP_CLOSE) {
            if (!c->closing) {
                uint8_t p[2] = { 0x03, 0xE8 };   // 1000
                queue_frame(c, CB_WS_OP_CLOSE, p, 2);
                c->closing = true;
            }
            c->close_after = true;
            cb_buf_consume(&c->in, (size_t)n);
            return flush(c);
        } else if (f.opcode == CB_WS_OP_PONG) {
            // nothing to do
        } else {
            if (f.opcode != CB_WS_OP_CONT) {
                if (c->msg_op != -1) { cb_ws_close(c, 1002); return false; }
                c->msg_op = f.opcode;
            } else if (c->msg_op == -1) {
                cb_ws_close(c, 1002);
                return false;
            }
            if (c->msg.len + f.len > CB_WS_MAX_MESSAGE) { cb_ws_close(c, 1009); return false; }
            if (f.fin && c->msg.len == 0) {
                // The common case: one frame, no copy.
                if (!c->closing && c->h && c->h->on_message) c->h->on_message(c, c->msg_op, payload, (size_t)f.len, c->ud);
                c->msg_op = -1;
            } else {
                cb_buf_append(&c->msg, payload, (size_t)f.len);
                if (f.fin) {
                    if (!c->closing && c->h && c->h->on_message) c->h->on_message(c, c->msg_op, c->msg.p, c->msg.len, c->ud);
                    cb_buf_free(&c->msg);
                    c->msg_op = -1;
                }
            }
        }
        // The handler may have closed this connection; it is still allocated
        // until the next loop pass, but must not be read further.
        if (c->dead) return false;
        cb_buf_consume(&c->in, (size_t)n);
        if (c->in.len == 0) {
            buf_give(c->srv, &c->in);
            return c->out.len ? flush(c) : true;
        }
    }
}

// ---- I/O and lifetime -------------------------------------------------------------

// cb_ws_send queues and marks; the loop's end-of-iteration hook writes each
// marked connection once. A commit's view and cast pushes to one player, and
// every push of a drain that reaches the same socket, leave in one send().
static void mark_dirty(conn *c) {
    cb_server *s = c->srv;
    if (c->dirty) return;
    if (s->ndirty == s->capdirty) {
        int cap = s->capdirty ? s->capdirty * 2 : 64;
        conn **d = realloc(s->dirty, (size_t)cap * sizeof *d);
        if (!d) { flush_now(c); return; }
        s->dirty = d;
        s->capdirty = cap;
    }
    s->dirty[s->ndirty++] = c;
    c->dirty = true;
}

static void flush_dirty(cb_loop *l, void *ud) {
    (void)l;
    cb_server *s = ud;
    // flush can close connections (the one it writes, never another), so the
    // list is walked by index and entries a free nulled are skipped.
    const bool batch = cb_loop_batches_sends(s->ctx->loop);
    for (int i = 0; i < s->ndirty; i++) {
        conn *c = s->dirty[i];
        if (!c) continue;
        c->dirty = false;
        if (c->dead || c->buried) continue;
        if (batch) send_queued(c);
        else flush_now(c);
    }
    s->ndirty = 0;
}

static void conn_free(conn *c) {
    if (c->dirty) {
        cb_server *s = c->srv;
        for (int i = 0; i < s->ndirty; i++) if (s->dirty[i] == c) s->dirty[i] = NULL;
    }
    if (c->sending) cb_loop_send_drop(loop_of(c), c->send_tok);
    buf_give(c->srv, &c->in);
    buf_give(c->srv, &c->out);
    buf_give(c->srv, &c->wbuf);
    cb_buf_free(&c->msg);
    cb_res_free(&c->res);
    if (c->file_fd >= 0) close(c->file_fd);
    if (c->job) job_put(c->srv, c->job);
    free(c->query);
    free(c->viewer);
    free(c);
}

static void unlink_conn(conn *c) {
    cb_server *s = c->srv;
    if (c->prev) c->prev->next = c->next; else s->all = c->next;
    if (c->next) c->next->prev = c->prev;
    s->n--;
}

static void reap(cb_loop *l, void *ud) {
    cb_server *s = ud;
    s->reap_timer = 0;
    while (s->grave) {
        conn *c = s->grave;
        s->grave = c->next;
        conn_free(c);
    }
}

static void conn_close(conn *c) {
    cb_server *s = c->srv;
    if (c->buried) return;
    if (c->fd >= 0) {
        cb_loop_remove(s->ctx->loop, c->fd);
        close(c->fd);
        c->fd = -1;
    }
    if (c->state == C_BUSY) {
        // A handler is running against c->req/c->res: free it when it is done.
        c->dead = true;
        return;
    }
    c->dead = true;
    c->buried = true;
    if (c->state == C_WS) {
        atomic_fetch_sub_explicit(&s->ctx->stats.ws_conns, 1, memory_order_relaxed);
        if (c->h && c->h->on_close) c->h->on_close(c, c->ud);
    } else {
        atomic_fetch_sub_explicit(&s->ctx->stats.http_conns, 1, memory_order_relaxed);
    }
    unlink_conn(c);
    c->prev = NULL;
    c->next = s->grave;
    s->grave = c;
    if (!s->reap_timer) s->reap_timer = cb_loop_timer(s->ctx->loop, 0, reap, s);
}

static void conn_io(cb_loop *l, int fd, int ev, void *ud) {
    conn *c = ud;
    if (ev & CB_EV_WRITE) {
        c->wblocked = false;   // (batched) room again: flush_dirty sends what waited
        if (!flush(c)) return;
    }
    if (ev & (CB_EV_READ | CB_EV_ERR)) {
        if (c->state == C_BUSY) {
            // Paused for reads; only an error can be reported here.
            if (ev & CB_EV_ERR) { cb_loop_remove(l, fd); close(fd); c->fd = -1; c->dead = true; }
            return;
        }
        for (;;) {
            ssize_t r = recv(fd, g_rd, sizeof g_rd, 0);
            if (r > 0) {
                buf_take(c, &c->in);
                cb_buf_append(&c->in, g_rd, (size_t)r);
                if (c->in.oom) { conn_close(c); return; }
                c->in.p[c->in.len] = 0;
                c->last_active = cb_loop_now(l);
                c->ping_sent = false;   // whatever the peer sent (a PONG, a frame) shows it is there
                size_t limit = c->state == C_WS ? CB_WS_MAX_MESSAGE + 64 : CB_HTTP_MAX_HEAD + (size_t)c->srv->o.max_body;
                // Past the server's cap, the request's route may take more (a media upload's).
                if (c->in.len > limit && c->state != C_WS) limit = CB_HTTP_MAX_HEAD + body_cap(c);
                if (c->in.len > limit) {
                    if (c->state == C_WS) { cb_ws_close(c, 1009); return; }
                    respond_now(c, 413, "Content Too Large");
                    flush(c);
                    return;
                }
                if ((size_t)r < sizeof g_rd) break;   // drained the socket
                continue;
            }
            if (r == 0) { conn_close(c); return; }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            conn_close(c);
            return;
        }
        if (c->state == C_WS) { ws_frames(c); return; }
        conn_try_parse(c);
    }
}

// Accept failed with `err`: counted, and said out loud at most once a minute with how many since the
// last line, as the connection cap's refusals are.
static void accept_failed(cb_server *s, int err) {
    s->shed++;
    int64_t now = cb_now_ms();
    if (now - s->shed_log_ms < 60000) return;
    if (err == EMFILE || err == ENFILE)
        CB_WARN("net", "out of fds (%s): %lld connections shed since the last report", strerror(err), (long long)s->shed);
    else
        CB_WARN("net", "accept: %s (%lld since the last report)", strerror(err), (long long)s->shed);
    s->shed = 0;
    s->shed_log_ms = now;
}

// Out of fds with a connection pending: gives up the reserve fd, accepts that connection and closes
// it, takes the reserve back. True when a connection was taken (and so more may be queued). A reserve that cannot be
// reopened stays closed, and the next call tries again.
static bool shed_one(cb_server *s, int lfd) {
    if (s->reserve_fd >= 0) { close(s->reserve_fd); s->reserve_fd = -1; }
    int fd = accept(lfd, NULL, NULL);
    if (fd >= 0) close(fd);
    s->reserve_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    return fd >= 0;
}

static void on_accept(cb_loop *l, int lfd, int ev, void *ud) {
    cb_server *s = ud;
    for (;;) {
        struct sockaddr_storage sa;
        socklen_t sl = sizeof sa;
        int fd = accept(lfd, (struct sockaddr *)&sa, &sl);
        if (fd < 0) {
            int e = errno;
            if (e == EINTR) continue;
            if (e == EAGAIN || e == EWOULDBLOCK) return;
            if (e != EMFILE && e != ENFILE) { accept_failed(s, e); return; }
            // Out of fds. Linux leaves the pending connection queued, so the listener stays readable
            // until it is taken: shed it (its peer sees the close, not a hang) and go on until the
            // backlog is empty. macOS drops that connection itself, and shed_one finds none.
            accept_failed(s, e);
            if (!shed_one(s, lfd)) return;
            continue;
        }
        if (s->n >= s->o.max_conns && !s->draining) {
            // The cap, said out loud: at most one line a minute, with how many were turned away since the last.
            s->refused++;
            int64_t now = cb_now_ms();
            if (now - s->refused_log_ms >= 60000) {
                CB_WARN("net", "connection cap %d reached: %lld refused since the last report (CBASE_MAX_CONNS)",
                        s->o.max_conns, (long long)s->refused);
                s->refused = 0;
                s->refused_log_ms = now;
            }
            close(fd);
            continue;
        }
        if (s->draining || set_nonblock(fd)) { close(fd); continue; }
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
#ifdef SO_NOSIGPIPE
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
        conn *c = calloc(1, sizeof *c);
        if (!c) { close(fd); continue; }
        c->srv = s;
        c->fd = fd;
        c->id = ++s->next_id;
        c->msg_op = -1;
        c->file_fd = -1;
        c->last_active = c->last_sent = cb_loop_now(l);
        cb_buf_init(&c->in);
        cb_buf_init(&c->out);
        cb_buf_init(&c->wbuf);
        cb_buf_init(&c->msg);
        cb_res_init(&c->res);
        char host[INET6_ADDRSTRLEN] = "?";
        if (sa.ss_family == AF_INET) inet_ntop(AF_INET, &((struct sockaddr_in *)&sa)->sin_addr, host, sizeof host);
        else if (sa.ss_family == AF_INET6) inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&sa)->sin6_addr, host, sizeof host);
        cb_strlcpy(c->peer, host, sizeof c->peer);
        if (cb_loop_add(l, fd, CB_EV_READ, conn_io, c) != CB_OK) { close(fd); conn_free(c); continue; }
        c->next = s->all;
        if (s->all) s->all->prev = c;
        s->all = c;
        s->n++;
        atomic_fetch_add_explicit(&s->ctx->stats.http_conns, 1, memory_order_relaxed);
        if (!s->sweep_timer) s->sweep_timer = cb_loop_timer(l, SWEEP_MS, sweep, s);   // the first connection: sweeps again
    }
}

// THE DRAIN'S HTTP CONNECTIONS (cb_server_drain, then each sweep until the loop stops): one with
// nothing of a request (no byte read, none waiting in the socket, nothing to send) is closed; every
// other is waited for, its request read, answered and the connection closed after (keep-alive is
// off while draining). So a request that had begun arriving when the drain began, or whose bytes
// were already in the socket, is answered rather than cut: a restart that closed it would be an
// error at the client. A request sent after the close is the peer's to retry (HTTP's idle race).
// The connections still arriving or answering are returned; the drain is over at 0 (and none busy).
static int drain_idle(cb_server *s) {
    int arriving = 0;
    for (conn *c = s->all, *next; c; c = next) {
        next = c->next;
        if (c->state != C_HTTP || c->dead) continue;
        if (c->started || c->in.len || c->req_len || c->out.len || c->sending || c->file_fd >= 0) { arriving++; continue; }
        char b;
        if (c->fd >= 0 && recv(c->fd, &b, 1, MSG_PEEK | MSG_DONTWAIT) > 0) { arriving++; continue; }
        conn_close(c);
    }
    return arriving;
}

// THE SWEEP runs once a second while a connection is open (every deadline it keeps is a
// connection's: a parked request's, a head's, an idle socket's, a WebSocket's PING) and not at
// all when none is: an idle box wakes nobody for it. The accept of a
// connection arms it again.
static void sweep(cb_loop *l, void *ud) {
    cb_server *s = ud;
    int64_t now = cb_loop_now(l);
    atomic_fetch_add_explicit(&s->sweeps, 1, memory_order_relaxed);
    for (conn *c = s->parked, *next; c; c = next) {   // a parked request whose time is up runs once more and answers
        next = c->park_next;
        if (now >= c->park_deadline) wake_conn(s, c, now);
    }
    // NEVER A STALL CLOSE ON A LATE SWEEP (the same rule as NEVER A CLOSE BEFORE A PING below): a
    // sweep that came late (the loop was held up well past its 1 s) has not had a pass of I/O in
    // that time, so a peer that was reading looks stalled. It restarts every owing connection's
    // clock instead, and a peer that is really not reading is closed stall_ms later.
    const bool late = s->last_sweep && now - s->last_sweep > 2 * SWEEP_MS && !s->draining;
    s->last_sweep = now;
    for (conn *c = s->all, *next; c; c = next) {
        next = c->next;
        if (c->dead) continue;
        // A PEER THAT DOES NOT READ, in one place for every state: a connection that owes bytes
        // (queued, in flight, or a file body still to read) and has had none taken for stall_ms is
        // closed. This covers a WebSocket whose CLOSE is queued behind an outbound cap (it no
        // longer reads, and cb_ws_close does nothing twice), a WebSocket that is open but not
        // reading, and an HTTP client that asked for a response and never reads it (the idle close
        // below waits for nothing owed). A connection that owes nothing keeps its clock at now, so
        // the clock starts when the debt does (to a sweep of it); a handler running (C_BUSY) owes
        // nothing yet, and its time does not count.
        if (!(c->out.len || c->wbuf.len || c->sending || c->file_fd >= 0) || c->state == C_BUSY || late) {
            c->last_sent = now;
        } else if (now - c->last_sent > s->o.stall_ms) {
            CB_WARN("net", "conn %llu: the peer has read nothing for %lld ms and %zu bytes are owed: closing it",
                    (unsigned long long)c->id, (long long)(now - c->last_sent),
                    c->out.len + c->wbuf.len + (size_t)c->file_left);
            conn_close(c);
            continue;
        }
        if (c->state == C_BUSY) continue;
        if (c->state == C_WS) {
            // Liveness is the WebSocket's own: a PING to a peer that has said nothing for
            // ws_ping_ms (a browser answers with a PONG by itself), and the close of one
            // that said nothing for ws_idle_ms, a PONG included. NEVER A CLOSE BEFORE A PING: a
            // sweep that came late (the loop held up past ws_idle_ms) pings first, and the close
            // waits for the next sweep, so a peer that would have answered is asked.
            const int64_t quiet = now - c->last_active;
            if (quiet > s->o.ws_idle_ms && (c->ping_sent || c->closing)) cb_ws_close(c, 1001);
            else if (!c->ping_sent && !c->closing && (quiet > s->o.ws_ping_ms || quiet > s->o.ws_idle_ms)) {
                c->ping_sent = true;
                int rc = queue_frame(c, CB_WS_OP_PING, "", 0);
                if (rc == CB_OK) flush(c);
                else if (rc != CB_E_FULL) conn_close(c);   // out of memory; CB_E_FULL: closed with 1008 already
            }
        } else if (c->started && now - c->started > s->o.head_ms) {
            respond_now(c, 408, "Request Timeout");
            flush(c);
        } else if (!c->started && !c->out.len && !c->sending && c->file_fd < 0 && now - c->last_active > s->o.idle_ms) {
            conn_close(c);
        }
    }
    if (s->draining) {
        int arriving = drain_idle(s);
        bool idle = s->busy == 0 && arriving == 0;
        if (idle || now >= s->drain_deadline) {
            if (!idle) CB_WARN("net", "drain timed out with %d request(s) in flight and %d arriving or answering", s->busy, arriving);
            cb_loop_stop(l);
            return;
        }
        s->sweep_timer = cb_loop_timer(l, 50, sweep, s);
        return;
    }
    s->sweep_timer = s->all ? cb_loop_timer(l, SWEEP_MS, sweep, s) : 0;
}

cb_server *cb_server_new(cb_ctx *ctx, const cb_server_opts *opts) {
    cb_server *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->ctx = ctx;
    if (opts) s->o = *opts; else cb_server_opts_default(&s->o);
    s->lfd = -1;
    s->reserve_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    return s;
}

// THE INHERITED LISTENER: systemd's socket activation (sd_listen_fds(3)'s protocol, done here
// without libsystemd). When LISTEN_PID is this process and LISTEN_FDS is at least 1, fd 3 is a
// listening socket the service manager made and keeps: serve listens on it instead of binding,
// whatever CBASE_LISTEN says (a different port is warned about). The manager's own copy holds the
// socket, and its queue, while serve restarts: a connection made in the gap waits in the backlog
// (the socket unit's Backlog=) for the next serve and is never refused (vm_unit.socket). So serve
// closes its copy on a drain like a socket of its own, and never shuts it down (shutdown(2) would
// end the queue for the manager's copy too). Only the first listen of a process takes it; a child
// inherits neither the fd (FD_CLOEXEC) nor the claim (LISTEN_PID is not its pid).
// -1: none inherited (bind as usual); -2: inherited and unusable (said why); else the fd.
static int inherited_listener(void) {
    static bool taken;
    int64_t pid = 0, n = 0;
    if (taken || !num_parse_i64_cstr(getenv("LISTEN_PID"), 1, INT32_MAX, &pid) || pid != (int64_t)getpid() ||
        !num_parse_i64_cstr(getenv("LISTEN_FDS"), 1, INT32_MAX, &n))
        return -1;
    taken = true;
    // A stream socket, and listening where the kernel says (Linux does; macOS has no SO_ACCEPTCONN
    // to read and answers ENOPROTOOPT).
    int fd = 3, type = 0, acc = 1;
    socklen_t tl = sizeof type, al = sizeof acc;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) < 0 || type != SOCK_STREAM ||
        (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &acc, &al) < 0 ? errno != ENOPROTOOPT : !acc)) {
        CB_ERROR("net", "LISTEN_FDS: fd 3 is not a listening stream socket");
        return -2;
    }
    if (n > 1) CB_WARN("net", "LISTEN_FDS is %lld: serve listens on fd 3 alone", (long long)n);
    if (set_nonblock(fd)) {
        CB_ERROR("net", "LISTEN_FDS: fd 3: %s", strerror(errno));
        return -2;
    }
    return fd;
}

int cb_server_listen(cb_server *s, const char *host, int port, int *bound_port) {
    int fd = inherited_listener();
    if (fd == -2) return CB_E_IO;
    const bool inherited = fd >= 0;
    if (!inherited) {
        struct addrinfo hints, *ai = NULL;
        memset(&hints, 0, sizeof hints);
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_flags = AI_PASSIVE | AI_NUMERICSERV;
        char ps[16];
        snprintf(ps, sizeof ps, "%d", port);
        int gr = getaddrinfo(host, ps, &hints, &ai);
        if (gr != 0) { CB_ERROR("net", "listen %s:%d: %s", host, port, gai_strerror(gr)); return CB_E_IO; }
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        int one = 1;
        if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) < 0 ||
            bind(fd, ai->ai_addr, ai->ai_addrlen) < 0 || listen(fd, s->o.backlog > 0 ? s->o.backlog : 512) < 0 || set_nonblock(fd)) {
            CB_ERROR("net", "listen %s:%d: %s", host, port, strerror(errno));
            if (fd >= 0) close(fd);
            freeaddrinfo(ai);
            return CB_E_IO;
        }
        freeaddrinfo(ai);
    }
    struct sockaddr_storage sa;
    socklen_t sl = sizeof sa;
    memset(&sa, 0, sizeof sa);
    getsockname(fd, (struct sockaddr *)&sa, &sl);
    int bound = ntohs(sa.ss_family == AF_INET6 ? ((struct sockaddr_in6 *)&sa)->sin6_port : ((struct sockaddr_in *)&sa)->sin_port);
    if (inherited) {
        if (port != 0 && bound != port) CB_WARN("net", "the inherited socket (LISTEN_FDS) is on port %d, not %d: serve listens on %d", bound, port, bound);
        CB_INFO("net", "the listener is the inherited socket, fd 3 (systemd socket activation)");
    }
    if (bound_port) *bound_port = bound;
    if (cb_loop_add(s->ctx->loop, fd, CB_EV_READ, on_accept, s) != CB_OK) { close(fd); return CB_E_IO; }
    cb_loop_after(s->ctx->loop, flush_dirty, s);
    s->lfd = fd;   // (the sweep starts with the first connection)
    return CB_OK;
}

void cb_server_drain(cb_server *s, int64_t timeout_ms) {
    if (s->draining) return;
    s->draining = true;
    s->drain_deadline = cb_loop_now(s->ctx->loop) + timeout_ms;
    // close, never shutdown: an inherited listener's queue is the service manager's to keep
    // (THE INHERITED LISTENER, above).
    if (s->lfd >= 0) { cb_loop_remove(s->ctx->loop, s->lfd); close(s->lfd); s->lfd = -1; }
    for (conn *c = s->all, *next; c; c = next) {
        next = c->next;
        if (c->state == C_WS) cb_ws_close(c, 1001);
    }
    drain_idle(s);
    if (s->sweep_timer) cb_loop_cancel(s->ctx->loop, s->sweep_timer);
    s->sweep_timer = cb_loop_timer(s->ctx->loop, 0, sweep, s);
}

void cb_server_free(cb_server *s) {
    if (!s) return;
    if (s->inline_ran)
        CB_INFO("net", "inline dispatch: %lld requests on the loop thread (%lld sent on to the pool), %lld over budget, valve tripped %lld times",
                (long long)s->inline_ran, (long long)s->inline_to_pool, (long long)s->inline_over, (long long)s->inline_tripped);
    while (s->all) {
        conn *c = s->all;
        if (c->state == C_BUSY) c->state = C_HTTP;   // the pool is gone: nothing runs against it
        conn_close(c);
    }
    if (s->reap_timer) cb_loop_cancel(s->ctx->loop, s->reap_timer);
    if (s->sweep_timer) cb_loop_cancel(s->ctx->loop, s->sweep_timer);
    reap(s->ctx->loop, s);
    if (s->lfd >= 0) close(s->lfd);
    if (s->reserve_fd >= 0) close(s->reserve_fd);
    free(s->dirty);
    while (s->job_chunks) { job_chunk *k = s->job_chunks; s->job_chunks = k->next; free(k); }
    while (s->n_spare) free(s->spare[--s->n_spare]);
    free(s);
}

void cb_server_ws_each(cb_server *s, void (*fn)(cb_ws *ws, void *ud), void *ud) {
    for (conn *c = s->all, *next; c; c = next) {
        next = c->next;
        if (c->state == C_WS && !c->dead && !c->closing) fn(c, ud);
    }
}
