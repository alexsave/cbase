// unit_server_edges.c - the server's defences against a client, over real
// sockets: a request that never finishes, a connection that says nothing,
// one connection too many, a body past the cap, and the WebSocket frames
// RFC 6455 refuses (a continuation with nothing to continue, a new message
// inside an unfinished one, an assembled message past the cap), with the
// ones it allows (fragments, PING with a payload, PONG, CLOSE) and a reader
// too slow to keep up. Timeouts are made short so the sweep runs here.
#include "t.h"

#include "lib_client.h"
#include "net/loop.h"
#include "net/router.h"
#include "net/server.h"
#include "net/ws.h"
#include "util/clock.h"
#include "util/err.h"
#include "util/log.h"
#include "util/pool.h"
#include "util/uuid.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

static cb_ctx g_ctx;
static cb_config g_cfg;
static int g_port;
static pthread_t g_thread;
static atomic_int g_flood_rc;

static void h_echo(cb_ctx *c, const cb_http_req *q, cb_http_res *s) { cb_res_send(s, 200, "text/plain", q->body, q->body_len); }
// Answers how many body bytes it was given, all of them checked.
static void h_len(cb_ctx *c, const cb_http_req *q, cb_http_res *s) {
    for (size_t i = 0; i < q->body_len; i++)
        if (q->body[i] != (uint8_t)('a' + i % 26)) { cb_res_text(s, 500, "garbled"); return; }
    char b[32];
    snprintf(b, sizeof b, "%zu", q->body_len);
    cb_res_text(s, 200, b);
}
// Routes with body caps of their own (router.h cb_route max_body), beside the server's 1024.
static const cb_route CAPPED[] = {
    { "POST", "/up", CB_ROUTE_POOL, h_len, 0, 64 * 1024 },          // more than the server's
    { "POST", "/tiny", CB_ROUTE_POOL, h_len, 0, 16 },               // less
    { "PUT", "/decks/:id/media", CB_ROUTE_POOL, h_len, 0, 8192 },   // a parameter route's
};
static void h_big(cb_ctx *c, const cb_http_req *q, cb_http_res *s) {
    static char big[4 << 20];
    memset(big, 'z', sizeof big);
    cb_res_send(s, 200, "application/octet-stream", big, sizeof big);
}
// More than any socket buffers hold, so the server still owes bytes while a peer is not reading.
static void h_huge(cb_ctx *c, const cb_http_req *q, cb_http_res *s) {
    static char huge[48 << 20];
    memset(huge, 'z', sizeof huge);
    cb_res_send(s, 200, "application/octet-stream", huge, sizeof huge);
}
static atomic_int g_slow_done;
static void h_slow(cb_ctx *c, const cb_http_req *q, cb_http_res *s) {
    usleep(250000);
    cb_res_send(s, 200, "text/plain", "slow", 4);
    atomic_fetch_add(&g_slow_done, 1);
}

static void ws_msg(cb_ws *ws, int op, const uint8_t *d, size_t n, void *ud) {
    if (n == 5 && memcmp(d, "stall", 5) == 0) {   // the loop held up past ws_idle_ms
        usleep(3200000);
        return;
    }
    if (n == 5 && memcmp(d, "flood", 5) == 0) {
        // Past what a reader may owe: the server drops it rather than buffer forever.
        static uint8_t chunk[256 * 1024];
        int rc = CB_OK;
        for (int i = 0; i < 64 && rc == CB_OK; i++) rc = cb_ws_send(ws, CB_WS_OP_BIN, chunk, sizeof chunk);
        atomic_store(&g_flood_rc, rc);
        return;
    }
    cb_ws_send(ws, op, d, n);
}
static const cb_ws_handlers WS = { NULL, ws_msg, NULL };
static void h_ws(cb_ctx *c, const cb_http_req *q, cb_http_res *s) { cb_ws_upgrade(q, s, &WS, NULL); }

static void *run(void *arg) {
    cb_loop_run(g_ctx.loop);
    return NULL;
}

static void start(void) {
    cb_log_init(CB_LOG_ERROR + 1, 0);
    memset(&g_cfg, 0, sizeof g_cfg);
    strcpy(g_cfg.allowed_origins, "https://ok.example");   // a socket's Origin is checked against it
    strcpy(g_cfg.public_url, "https://own.example/prefix");   // and the public URL's own origin is always allowed
    cb_config_public_origin_set(&g_cfg);
    g_ctx.cfg = &g_cfg;
    g_ctx.loop = cb_loop_new();
    g_ctx.req_pool = cb_pool_new(2, "tedge");
    g_ctx.router = cb_router_new();
    cb_router_add(g_ctx.router, "POST", "/echo", CB_ROUTE_POOL, h_echo);
    cb_router_add(g_ctx.router, "POST", "/slow", CB_ROUTE_POOL, h_slow);
    cb_router_add(g_ctx.router, "GET", "/big", CB_ROUTE_POOL, h_big);
    cb_router_add(g_ctx.router, "GET", "/huge", CB_ROUTE_POOL, h_huge);
    cb_router_add(g_ctx.router, "GET", "/ws", CB_ROUTE_LOOP, h_ws);
    cb_router_add(g_ctx.router, "POST", "/len", CB_ROUTE_POOL, h_len);
    T_EQ_INT(cb_router_add_all(g_ctx.router, CAPPED, 3), CB_OK);
    cb_server_opts o;
    cb_server_opts_default(&o);
    o.max_body = 1024;
    o.idle_ms = 300;
    o.head_ms = 300;
    o.ws_idle_ms = 2500;
    o.ws_ping_ms = 1500;
    o.stall_ms = 1500;
    o.max_conns = 6;
    g_ctx.server = cb_server_new(&g_ctx, &o);
    T_EQ_INT(cb_server_listen(g_ctx.server, "127.0.0.1", 0, &g_port), CB_OK);
    pthread_create(&g_thread, NULL, run, NULL);
}

// Everything the server sends on fd until it closes (or timeout_ms passes).
static void read_until_closed(int fd, cb_buf *out, int timeout_ms, bool *closed) {
    *closed = false;
    int64_t t0 = cb_mono_ms();
    while (cb_mono_ms() - t0 < timeout_ms) {
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, 100) <= 0) continue;
        char b[4096];
        ssize_t n = recv(fd, b, sizeof b, 0);
        if (n <= 0) { *closed = true; return; }
        cb_buf_append(out, b, (size_t)n);
    }
}

static void http_defences(void) {
    cb_buf in;
    bool closed;
    // A request line that is not one: 400, then closed.
    int fd = tc_connect(g_port);
    T_CHECK(write(fd, "BLAH\r\n\r\n", 8) == 8);
    cb_buf_init(&in);
    read_until_closed(fd, &in, 3000, &closed);
    T_CHECK(cb_starts_with(cb_buf_cstr(&in), "HTTP/1.1 400 "));
    T_CHECK(closed);
    close(fd);
    cb_buf_free(&in);
    // A body past the cap: 413.
    tc_response r;
    char big[2048];
    memset(big, 'b', sizeof big);
    T_EQ_INT(tc_http(g_port, "POST", "/echo", NULL, big, sizeof big, &r), 0);
    T_EQ_INT(r.status, 413);
    tc_response_free(&r);
    // A request that started and never finished: 408 once head_ms has gone.
    fd = tc_connect(g_port);
    T_CHECK(write(fd, "GET /echo HTTP/1.1\r\nHost:", 25) == 25);
    cb_buf_init(&in);
    read_until_closed(fd, &in, 4000, &closed);
    T_CHECK(cb_starts_with(cb_buf_cstr(&in), "HTTP/1.1 408 "));
    T_CHECK(closed);
    close(fd);
    cb_buf_free(&in);
    // A connection that never says anything: closed once idle_ms has gone, with nothing sent.
    fd = tc_connect(g_port);
    cb_buf_init(&in);
    read_until_closed(fd, &in, 4000, &closed);
    T_CHECK(closed);
    T_EQ_INT(in.len, 0);
    close(fd);
    cb_buf_free(&in);
}

static int close_code(int fd);
static void frame(int fd, bool fin, int op, const void *data, size_t len);

// A head that never ends, past the head's cap and the body's: refused before it is parsed (413),
// or by the parser once the head alone is too long (431), and closed either way.
static void a_head_past_every_cap(void) {
    static char big[20000];
    memset(big, 'a', sizeof big);
    int fd = tc_connect(g_port);
    T_CHECK(write(fd, big, sizeof big) == (ssize_t)sizeof big);
    cb_buf in;
    cb_buf_init(&in);
    bool closed;
    read_until_closed(fd, &in, 3000, &closed);
    T_CHECK(cb_starts_with(cb_buf_cstr(&in), "HTTP/1.1 413 ") || cb_starts_with(cb_buf_cstr(&in), "HTTP/1.1 431 "));
    T_CHECK(closed);
    close(fd);
    cb_buf_free(&in);
}

// A client that leaves while its request runs on the pool: the connection is freed when the handler
// is done (nothing is written to it), and the server goes on serving. More times than the cap on
// connections (6): one never freed would leave no room for the next.
static void a_client_gone_mid_request(void) {
    for (int k = 0; k < 7; k++) {
        atomic_store(&g_slow_done, 0);
        const long open0 = atomic_load(&g_ctx.stats.http_conns);
        int fd = tc_connect(g_port);
        const char *rq = "POST /slow HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\nx";
        T_CHECK(write(fd, rq, strlen(rq)) == (ssize_t)strlen(rq));
        usleep(50000);   // on the pool now
        close(fd);
        for (int i = 0; i < 300 && !atomic_load(&g_slow_done); i++) usleep(10000);
        T_EQ_INT(atomic_load(&g_slow_done), 1);
        // Freed at once, not left to the idle sweep (idle_ms 300, every second).
        int64_t t0 = cb_mono_ms();
        // (Not above where it was: an idle connection an earlier test left may be reaped meanwhile.)
        while (atomic_load(&g_ctx.stats.http_conns) > open0 && cb_mono_ms() - t0 < 250) usleep(2000);
        T_CHECK(atomic_load(&g_ctx.stats.http_conns) <= open0);
    }
    tc_response r;
    T_EQ_INT(tc_http(g_port, "POST", "/echo", NULL, "hi", 2, &r), 0);
    T_EQ_INT(r.status, 200);
    tc_response_free(&r);
}

// A client that resets its connection while a big answer is still being written: the next write
// fails, the connection is closed and freed at once, and the server goes on serving.
static void a_reset_mid_answer(void) {
    const long open0 = atomic_load(&g_ctx.stats.http_conns);
    int fd = tc_connect(g_port);
    const char *rq = "GET /big HTTP/1.1\r\nHost: x\r\n\r\n";
    T_CHECK(write(fd, rq, strlen(rq)) == (ssize_t)strlen(rq));
    char b[4096];
    struct pollfd p = { fd, POLLIN, 0 };
    T_CHECK(poll(&p, 1, 3000) == 1 && recv(fd, b, sizeof b, 0) > 0);   // it is being written
    struct linger lg = { 1, 0 };
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    close(fd);   // a reset, not a close
    int64_t t0 = cb_mono_ms();
    while (atomic_load(&g_ctx.stats.http_conns) > open0 && cb_mono_ms() - t0 < 2000) usleep(2000);
    T_CHECK(atomic_load(&g_ctx.stats.http_conns) <= open0);
    tc_response r;
    T_EQ_INT(tc_http(g_port, "POST", "/echo", NULL, "hi", 2, &r), 0);
    T_EQ_INT(r.status, 200);
    tc_response_free(&r);
}

// A WebSocket that says nothing is sent a PING once ws_ping_ms has gone (a browser answers one by
// itself), and closed (1001) once ws_idle_ms has: a PING it was sent is not news from it.
static void a_silent_websocket_is_pinged_then_closed(void) {
    int fd = tc_ws_open(g_port, "/ws", NULL);
    T_CHECK(fd >= 0);
    cb_buf m;
    cb_buf_init(&m);
    T_EQ_INT(tc_ws_recv(fd, 3000, &m), CB_WS_OP_PING);
    T_EQ_INT(close_code(fd), 1001);
    cb_buf_free(&m);
    close(fd);
}

// A sweep that comes late - the loop was held up past ws_idle_ms - still pings a silent
// WebSocket before it closes it: the close waits for the next sweep.
static void a_late_sweep_pings_before_it_closes(void) {
    int quiet = tc_ws_open(g_port, "/ws", NULL), staller = tc_ws_open(g_port, "/ws", NULL);
    T_CHECK(quiet >= 0 && staller >= 0);
    frame(staller, true, CB_WS_OP_TEXT, "stall", 5);
    cb_buf m;
    cb_buf_init(&m);
    T_EQ_INT(tc_ws_recv(quiet, 6000, &m), CB_WS_OP_PING);
    T_EQ_INT(close_code(quiet), 1001);
    cb_buf_free(&m);
    close(quiet);
    close(staller);
}

static void one_connection_too_many(void) {
    int fds[6];
    for (int i = 0; i < 6; i++) fds[i] = tc_connect(g_port);
    usleep(100 * 1000);
    // The seventh is closed at once, its request unanswered.
    int extra = tc_connect(g_port);
    static const char REQ[] = "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\nx";
    if (write(extra, REQ, sizeof REQ - 1) < 0) {}
    cb_buf in;
    cb_buf_init(&in);
    bool closed;
    read_until_closed(extra, &in, 1000, &closed);
    T_CHECK(closed);
    T_EQ_INT(in.len, 0);
    close(extra);
    cb_buf_free(&in);
    for (int i = 0; i < 6; i++) close(fds[i]);
    usleep(1500 * 1000);   // the sweep lets the six go
    tc_response r;
    T_EQ_INT(tc_http(g_port, "POST", "/echo", NULL, "x", 1, &r), 0);
    T_EQ_INT(r.status, 200);
    tc_response_free(&r);
}

// One frame with the fin bit and opcode given, masked as a client's must be.
static void frame(int fd, bool fin, int op, const void *data, size_t len) {
    uint8_t mask[4] = { 1, 2, 3, 4 };
    uint8_t hdr[14];
    size_t hn = cb_ws_frame_header(hdr, fin, op, len, mask);
    uint8_t *f = malloc(hn + len + 1);
    memcpy(f, hdr, hn);
    memcpy(f + hn, data, len);
    cb_ws_unmask(f + hn, len, mask);
    T_CHECK(write(fd, f, hn + len) == (ssize_t)(hn + len));
    free(f);
}

// The close code of the next frame, which must be a CLOSE (-1 otherwise).
static int close_code(int fd) {
    cb_buf m;
    cb_buf_init(&m);
    int op = tc_ws_recv(fd, 3000, &m);
    int code = op == CB_WS_OP_CLOSE && m.len >= 2 ? (m.p[0] << 8 | m.p[1]) : -1;
    cb_buf_free(&m);
    return code;
}

// Sends PINGs on a WebSocket, without reading a byte, until `pings` have gone or the server stops
// taking them (it queued its CLOSE and no longer reads). Returns how many were sent.
static size_t send_pings_unread(int fd, size_t pings) {
    uint8_t payload[125];
    memset(payload, 'p', sizeof payload);
    uint8_t mask[4] = { 1, 2, 3, 4 };
    uint8_t hdr[14];
    size_t hn = cb_ws_frame_header(hdr, true, CB_WS_OP_PING, sizeof payload, mask);
    uint8_t one[sizeof hdr + sizeof payload];
    memcpy(one, hdr, hn);
    memcpy(one + hn, payload, sizeof payload);
    cb_ws_unmask(one + hn, sizeof payload, mask);
    const size_t fn = hn + sizeof payload;
    enum { BATCH = 32 };
    uint8_t *batch = malloc(BATCH * fn);
    for (int i = 0; i < BATCH; i++) memcpy(batch + (size_t)i * fn, one, fn);
    size_t sent = 0;
    while (sent < pings) {
        size_t k = pings - sent < BATCH ? pings - sent : BATCH;
        // A server that has queued its CLOSE stops reading, so a write may never get room: wait
        // for room with a deadline, and read what is there once the server stops taking more.
        size_t off = 0;
        bool stalled = false;
        while (off < k * fn) {
            struct pollfd po = { fd, POLLOUT, 0 };
            if (poll(&po, 1, 500) <= 0) { stalled = true; break; }
            ssize_t w = send(fd, batch + off, k * fn - off, MSG_DONTWAIT);
            if (w < 0 && (errno == EAGAIN || errno == EINTR)) continue;
            if (w <= 0) { stalled = true; break; }   // the server dropped us
            off += (size_t)w;
        }
        if (stalled) break;
        sent += k;
        usleep(200);   // a rate, not a synchronisation: the server reads about as fast as this sends (a backlog past one message is 1009)
    }
    free(batch);
    return sent;
}

// A client sends 3 * CB_WS_MAX_QUEUED bytes worth of PONGs owed, as PINGs (125-byte payloads), without reading
// a byte, then reads what the server sent: the server must have answered some PINGs and then closed
// (1008), long before it owed all of them. Without the cap on PONGs it answers every one and
// never closes (and its queue grew by the whole flood).
static void ping_flood_is_dropped(void) {
    int fd = tc_ws_open(g_port, "/ws", NULL);
    T_CHECK(fd >= 0);
    int small = 4096;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
    const size_t pong_bytes = 2 + 125;   // what each PING owes
    const size_t pings = 3 * CB_WS_MAX_QUEUED / pong_bytes;
    const size_t sent = send_pings_unread(fd, pings);
    // Read it all: PONGs, then (with the cap) the CLOSE.
    cb_buf in;
    cb_buf_init(&in);
    size_t pongs = 0;
    int code = -1;
    for (;;) {
        if (code != -1) break;
        uint8_t rd[16384];
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, 1000) <= 0) break;
        ssize_t r = read(fd, rd, sizeof rd);
        if (r <= 0) break;
        cb_buf_append(&in, rd, (size_t)r);
        for (;;) {
            cb_ws_frame f;
            int n = in.len ? cb_ws_frame_parse(in.p, in.len, 1u << 20, &f) : 0;
            if (n <= 0) break;
            if (f.opcode == CB_WS_OP_PONG) pongs++;
            else if (f.opcode == CB_WS_OP_CLOSE && f.len >= 2) code = in.p[f.header_len] << 8 | in.p[f.header_len + 1];
            cb_buf_consume(&in, (size_t)n);
        }
    }
    printf("ping flood: sent %zu of %zu PINGs, read %zu PONGs, close code %d\n", sent, pings, pongs, code);
    // The server closed on us with our PINGs still unread, so the kernel may reset the connection
    // and take the CLOSE frame with it: the code is 1008 when it arrives, and what must hold either
    // way is that the PINGs were not all answered.
    T_CHECK(code == -1 || code == 1008);
    T_CHECK(pongs < pings);
    T_CHECK(sent < pings || code == 1008);
    cb_buf_free(&in);
    close(fd);
}

// A peer that stops reading while the server owes it bytes is closed after stall_ms, whatever the
// state: here a WebSocket whose CLOSE (1008, the outbound cap) is queued and never read. The socket
// is not read at all after the flood, so only the stall close can free it.
static void ws_that_never_reads_its_close_is_dropped(void) {
    const long open0 = atomic_load(&g_ctx.stats.ws_conns);
    int fd = tc_ws_open(g_port, "/ws", NULL);
    T_CHECK(fd >= 0);
    int small = 4096;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
    size_t sent = send_pings_unread(fd, 3 * CB_WS_MAX_QUEUED / (2 + 125));
    T_CHECK(sent > 0);
    int64_t t0 = cb_mono_ms();
    while (atomic_load(&g_ctx.stats.ws_conns) > open0 && cb_mono_ms() - t0 < 6000) usleep(10000);
    printf("stalled websocket: gone after %lld ms\n", (long long)(cb_mono_ms() - t0));
    T_CHECK(atomic_load(&g_ctx.stats.ws_conns) <= open0);
    close(fd);
}

// An HTTP client that asks for a 4 MiB answer and never reads it: closed after stall_ms.
static void http_client_that_never_reads_is_dropped(void) {
    const long open0 = atomic_load(&g_ctx.stats.http_conns);
    int fd = tc_connect(g_port);
    int small = 4096;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
    const char *rq = "GET /big HTTP/1.1\r\nHost: x\r\n\r\n";
    T_CHECK(write(fd, rq, strlen(rq)) == (ssize_t)strlen(rq));
    int64_t t0 = cb_mono_ms();
    while (atomic_load(&g_ctx.stats.http_conns) <= open0 && cb_mono_ms() - t0 < 2000) usleep(1000);   // accepted
    T_CHECK(atomic_load(&g_ctx.stats.http_conns) > open0);
    t0 = cb_mono_ms();
    while (atomic_load(&g_ctx.stats.http_conns) > open0 && cb_mono_ms() - t0 < 6000) usleep(10000);
    printf("stalled http: gone after %lld ms\n", (long long)(cb_mono_ms() - t0));
    T_CHECK(atomic_load(&g_ctx.stats.http_conns) <= open0);
    close(fd);
}

// A slow reader that takes some every stall_ms / 3, for longer than stall_ms several times over, is
// not closed and gets the whole body.
static void slow_reader_is_not_dropped(void) {
    int fd = tc_connect(g_port);
    // A window the size of a read: a 4 KiB one stalls Linux's window updates and starves the reader on its own.
    int small = 512 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
    const char *rq = "GET /big HTTP/1.1\r\nHost: x\r\n\r\n";
    T_CHECK(write(fd, rq, strlen(rq)) == (ssize_t)strlen(rq));
    const size_t body = 4u << 20;
    size_t total = 0;
    bool closed = false;
    int64_t t0 = cb_mono_ms();
    static char b[65536];
    while (total < body && !closed && cb_mono_ms() - t0 < 30000) {
        usleep(500000);   // stall_ms / 3
        size_t got = 0;
        while (got < (512u << 10)) {
            struct pollfd p = { fd, POLLIN, 0 };
            if (poll(&p, 1, 100) <= 0) break;
            ssize_t n = recv(fd, b, sizeof b, 0);
            if (n <= 0) { closed = true; break; }
            got += (size_t)n;
        }
        total += got;
    }
    const int64_t took = cb_mono_ms() - t0;
    printf("slow reader: %zu bytes in %lld ms\n", total, (long long)took);
    T_CHECK(took > 2 * 1500);   // it did last past stall_ms, more than once
    T_CHECK(total >= body);     // the head and the whole body
    close(fd);
}

// A loop held up past stall_ms (a handler that blocks it) does not make the sweep that follows close
// a peer that was reading: the late sweep restarts the clocks, as it pings before it closes.
static void late_sweep_does_not_close_a_reading_peer(void) {
    const long open0 = atomic_load(&g_ctx.stats.http_conns);
    int fd = tc_connect(g_port);
    const char *rq = "GET /huge HTTP/1.1\r\nHost: x\r\n\r\n";
    T_CHECK(write(fd, rq, strlen(rq)) == (ssize_t)strlen(rq));
    const size_t body = 48u << 20;
    size_t total = 0;
    static char b[65536];
    struct pollfd p = { fd, POLLIN, 0 };
    T_CHECK(poll(&p, 1, 3000) == 1);
    ssize_t n = recv(fd, b, sizeof b, 0);
    T_CHECK(n > 0);
    total += n > 0 ? (size_t)n : 0;
    int staller = tc_ws_open(g_port, "/ws", NULL);
    T_CHECK(staller >= 0);
    const long sweeps0 = cb_server_sweeps(g_ctx.server);
    frame(staller, true, CB_WS_OP_TEXT, "stall", 5);   // the loop is held 3.2 s: past stall_ms
    // Not reading until the hold is over and a sweep has run after it (the late one): only then is the
    // peer judged, with nothing sent in between to make it look alive.
    int64_t w0 = cb_mono_ms();
    while ((cb_server_sweeps(g_ctx.server) <= sweeps0 + 1 || cb_mono_ms() - w0 < 3400) && cb_mono_ms() - w0 < 10000) usleep(5000);
    int64_t t0 = cb_mono_ms();
    bool closed = false;
    while (total < body && !closed && cb_mono_ms() - t0 < 30000) {
        struct pollfd q = { fd, POLLIN, 0 };
        if (poll(&q, 1, 200) <= 0) continue;
        n = recv(fd, b, sizeof b, 0);
        if (n <= 0) { closed = true; break; }
        total += (size_t)n;
    }
    printf("late sweep: %zu of %zu bytes, closed %d\n", total, body, (int)closed);
    T_CHECK(total >= body);
    close(staller);
    close(fd);
    int64_t t1 = cb_mono_ms();
    while (atomic_load(&g_ctx.stats.http_conns) > open0 && cb_mono_ms() - t1 < 2000) usleep(2000);
}

static void websocket_rules(void) {
    cb_buf m;
    cb_buf_init(&m);
    // Fragments: TEXT without fin, then CONT with it: one message, echoed whole.
    int fd = tc_ws_open(g_port, "/ws", NULL);
    T_CHECK(fd >= 0);
    frame(fd, false, CB_WS_OP_TEXT, "hel", 3);
    frame(fd, false, CB_WS_OP_CONT, "lo ", 3);
    frame(fd, true, CB_WS_OP_CONT, "you", 3);
    T_EQ_INT(tc_ws_recv(fd, 3000, &m), CB_WS_OP_TEXT);
    T_EQ_STR(cb_buf_cstr(&m), "hello you");
    // A PING's payload comes back in its PONG; a PONG is answered with nothing.
    frame(fd, true, CB_WS_OP_PONG, "x", 1);
    frame(fd, true, CB_WS_OP_PING, "abc", 3);
    T_EQ_INT(tc_ws_recv(fd, 3000, &m), CB_WS_OP_PONG);
    T_EQ_STR(cb_buf_cstr(&m), "abc");
    // A CLOSE is answered with 1000 and the connection ends.
    frame(fd, true, CB_WS_OP_CLOSE, "\x03\xe8", 2);
    T_EQ_INT(close_code(fd), 1000);
    close(fd);
    // A continuation with nothing to continue: 1002.
    fd = tc_ws_open(g_port, "/ws", NULL);
    frame(fd, true, CB_WS_OP_CONT, "x", 1);
    T_EQ_INT(close_code(fd), 1002);
    close(fd);
    // A new message inside an unfinished one: 1002.
    fd = tc_ws_open(g_port, "/ws", NULL);
    frame(fd, false, CB_WS_OP_TEXT, "a", 1);
    frame(fd, true, CB_WS_OP_BIN, "b", 1);
    T_EQ_INT(close_code(fd), 1002);
    close(fd);
    // Fragments adding up past the message cap: 1009.
    fd = tc_ws_open(g_port, "/ws", NULL);
    size_t part = CB_WS_MAX_MESSAGE / 2 + 16;
    char *big = calloc(1, part);
    frame(fd, false, CB_WS_OP_BIN, big, part);
    frame(fd, true, CB_WS_OP_CONT, big, part);
    T_EQ_INT(close_code(fd), 1009);
    free(big);
    close(fd);
    // A reader that owes more than CB_WS_MAX_QUEUED is dropped with 1008.
    fd = tc_ws_open(g_port, "/ws", NULL);
    int small = 4096;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
    atomic_store(&g_flood_rc, 1);
    frame(fd, true, CB_WS_OP_TEXT, "flood", 5);
    for (int i = 0; i < 300 && atomic_load(&g_flood_rc) == 1; i++) usleep(10000);
    T_EQ_INT(atomic_load(&g_flood_rc), CB_E_FULL);
    close(fd);
    // A client that floods PINGs and never reads is dropped with 1008 too: each PING owes a PONG,
    // and the PONGs count against CB_WS_MAX_QUEUED like any other frame.
    ping_flood_is_dropped();
    // A socket that sends nothing for ws_idle_ms: closed with 1001.
    fd = tc_ws_open(g_port, "/ws", NULL);
    int64_t t0 = cb_mono_ms();
    int code = close_code(fd);
    if (code == -1) code = close_code(fd);   // the sweep runs once a second
    T_EQ_INT(code, 1001);
    T_CHECK(cb_mono_ms() - t0 >= 2000);
    close(fd);
    cb_buf_free(&m);
}

static void drain_post(cb_loop *l, void *ud) { cb_server_drain(g_ctx.server, 2000); }

// A drain answers what is open, closes every WebSocket with 1001 and stops: an idle keep-alive
// connection is closed with nothing sent, and a request on the pool is answered (and its connection
// closed) before the loop stops.
static void drain_closes_sockets(void) {
    int fd = tc_ws_open(g_port, "/ws", NULL);
    T_CHECK(fd >= 0);
    int kfd = tc_connect(g_port);
    tc_response r;
    T_EQ_INT(tc_request(kfd, "POST", "/echo", NULL, "k", 1, 3000, &r), 0);   // answered, kept alive
    T_EQ_INT(r.status, 200);
    tc_response_free(&r);
    int sfd = tc_connect(g_port);
    const char *rq = "POST /slow HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\nx";
    T_CHECK(write(sfd, rq, strlen(rq)) == (ssize_t)strlen(rq));
    usleep(50000);   // on the pool now
    const int64_t t0 = cb_mono_ms();
    T_EQ_INT(cb_loop_post(g_ctx.loop, drain_post, NULL), CB_OK);
    T_EQ_INT(close_code(fd), 1001);
    close(fd);
    cb_buf in;
    bool closed;
    cb_buf_init(&in);
    read_until_closed(kfd, &in, 3000, &closed);
    T_CHECK(closed);
    T_CHECK(cb_mono_ms() - t0 < 200);   // by the drain itself, not by the idle sweep (idle_ms 300)
    T_EQ_INT(in.len, 0);
    close(kfd);
    cb_buf_reset(&in);
    read_until_closed(sfd, &in, 3000, &closed);
    T_CHECK(cb_starts_with(cb_buf_cstr(&in), "HTTP/1.1 200 "));
    T_CHECK(strstr(cb_buf_cstr(&in), "Connection: close") != NULL);
    T_CHECK(closed);
    close(sfd);
    cb_buf_free(&in);
    pthread_join(g_thread, NULL);
    cb_pool_free(g_ctx.req_pool);
    cb_server_free(g_ctx.server);
    cb_router_free(g_ctx.router);
    cb_loop_free(g_ctx.loop);
}

// THE SWEEP runs only while a connection is open: none in 1.5 s with none, and its deadlines kept
// with one (a silent WebSocket is pinged: a_silent_websocket_is_pinged_then_closed).
static void no_connection_no_sweep(void) {
    usleep(1300000);   // the connections of the tests before have gone, and the sweep with them
    const int64_t s0 = cb_server_sweeps(g_ctx.server);
    usleep(1500000);
    T_EQ_INT((int)(cb_server_sweeps(g_ctx.server) - s0), 0);
    int fd = tc_connect(g_port);
    T_CHECK(fd >= 0);
    usleep(1500000);
    T_CHECK(cb_server_sweeps(g_ctx.server) - s0 >= 1);
    close(fd);
}

// A WebSocket upgrade's Origin, over a real socket (router.h cb_router_upgrade_origin_ok): a listed
// one upgrades, as does the public URL's own origin; an unlisted one is 403 and never 101, and none at
// all (a native client) upgrades.
static void upgrades_by_origin(void) {
    int fd = tc_ws_open(g_port, "/ws", "Origin: https://ok.example\r\n");
    T_CHECK(fd >= 0);
    if (fd >= 0) close(fd);
    fd = tc_ws_open(g_port, "/ws", NULL);
    T_CHECK(fd >= 0);
    if (fd >= 0) close(fd);
    T_EQ_INT(tc_ws_open(g_port, "/ws", "Origin: https://evil.example\r\n"), -1);
    // A page the deployment serves under its public URL's path prefix: its own origin upgrades.
    fd = tc_ws_open(g_port, "/ws", "Origin: https://own.example\r\n");
    T_CHECK(fd >= 0);
    if (fd >= 0) close(fd);
    T_EQ_INT(tc_ws_open(g_port, "/ws", "Origin: https://own.example.evil\r\n"), -1);
    // What the refused one is answered: 403, no handshake.
    fd = tc_connect(g_port);
    const char *q = "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    "Origin: https://evil.example\r\n\r\n";
    T_CHECK(write(fd, q, strlen(q)) == (ssize_t)strlen(q));
    cb_buf in;
    cb_buf_init(&in);
    bool closed;
    read_until_closed(fd, &in, 1000, &closed);
    T_CHECK(cb_starts_with(cb_buf_cstr(&in), "HTTP/1.1 403 "));
    T_CHECK(strstr(cb_buf_cstr(&in), "Sec-WebSocket-Accept") == NULL);
    close(fd);
    cb_buf_free(&in);
}

// A body of n bytes to `path`: the status, and the length the handler saw in *seen.
static int send_body(const char *method, const char *path, size_t n, long *seen) {
    char *b = malloc(n + 1);
    for (size_t i = 0; i < n; i++) b[i] = (char)('a' + i % 26);
    tc_response r;
    int st = tc_http(g_port, method, path, NULL, b, n, &r) == 0 ? r.status : -1;
    *seen = st == 200 ? strtol(cb_buf_cstr(&r.body), NULL, 10) : -1;
    if (st >= 0) tc_response_free(&r);
    free(b);
    return st;
}

// The head alone, with a Content-Length: the status line the server answers before any body
// byte is sent, or 0 when it answers nothing within wait_ms (it is waiting for the body; under
// head_ms, 300 ms here, after which an unfinished request is 408).
static int head_only(const char *method, const char *path, size_t n, int wait_ms) {
    int fd = tc_connect(g_port);
    char h[256];
    int hn = snprintf(h, sizeof h, "%s %s HTTP/1.1\r\nHost: x\r\nContent-Length: %zu\r\n\r\n", method, path, n);
    T_CHECK(write(fd, h, (size_t)hn) == hn);
    cb_buf in;
    cb_buf_init(&in);
    bool closed;
    read_until_closed(fd, &in, wait_ms, &closed);
    int st = 0;
    sscanf(cb_buf_cstr(&in), "HTTP/1.1 %d", &st);
    close(fd);
    cb_buf_free(&in);
    return st;
}

// Each route's own cap, at the boundary: the cap is taken, one byte more is 413, and that 413
// comes from the head alone, before the body is read. A route without one keeps the server's.
static void per_route_body_caps(void) {
    static const struct { const char *method, *path; size_t cap; } caps[] = {
        { "POST", "/up", 64 * 1024 }, { "POST", "/tiny", 16 }, { "PUT", "/decks/d1/media", 8192 }, { "POST", "/len", 1024 },
    };
    T_EQ_INT((long long)cb_router_max_body(g_ctx.router), 64 * 1024);
    for (int i = 0; i < 4; i++) {
        long seen = 0;
        T_EQ_INT(send_body(caps[i].method, caps[i].path, caps[i].cap, &seen), 200);
        T_EQ_INT(seen, (long long)caps[i].cap);
        T_EQ_INT(send_body(caps[i].method, caps[i].path, caps[i].cap + 1, &seen), 413);
        T_EQ_INT(head_only(caps[i].method, caps[i].path, caps[i].cap + 1, 2000), 413);
        T_EQ_INT(head_only(caps[i].method, caps[i].path, caps[i].cap, 150), 0);   // within it: it waits for the body
    }
    // The upload's whole cap sent at once, far past the server's own cap in one burst, is read.
    long seen = 0;
    T_EQ_INT(send_body("POST", "/up", 60 * 1024, &seen), 200);
    T_EQ_INT(seen, 60 * 1024);
}

int main(void) {
    start();
    T_RUN(http_defences);
    T_RUN(per_route_body_caps);
    T_RUN(upgrades_by_origin);
    T_RUN(a_head_past_every_cap);
    T_RUN(a_client_gone_mid_request);
    T_RUN(a_reset_mid_answer);
    T_RUN(a_silent_websocket_is_pinged_then_closed);
    T_RUN(a_late_sweep_pings_before_it_closes);
    T_RUN(one_connection_too_many);
    T_RUN(websocket_rules);
    T_RUN(ws_that_never_reads_its_close_is_dropped);
    T_RUN(http_client_that_never_reads_is_dropped);
    T_RUN(slow_reader_is_not_dropped);
    T_RUN(late_sweep_does_not_close_a_reading_peer);
    T_RUN(no_connection_no_sweep);
    T_RUN(drain_closes_sockets);
    return T_DONE();
}
