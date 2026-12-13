// unit_backup_local.c - local backups (store/backup.h, blob_dir.h, backup_hook.h): the directory as a
// place, one daily copy per UTC day and the days kept, the off-site hook, the check-in and the status.
// The clock is the test's own (cb_backup_opts.now_ms); the hook is a shell script the test writes; the
// check-in goes to lib_tls's loopback TLS server.
#include "cbase/backup.h"
#include "cbase/provider.h"
#include "store/backup.h"
#include "store/backup_hook.h"
#include "store/blob_dir.h"
#include "store/store.h"
#include "t.h"
#include "lib_proc.h"
#include "lib_platform_store.h"
#include "lib_tls.h"
#include "net/https.h"
#include "net/loop.h"
#include "spawn.h"
#include "util/clock.h"
#include "util/err.h"
#include "util/log.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static char g_dir[256];     // the test's scratch directory
static char g_place[512];   // the backup directory
static char g_db[300];

// The server's loop and child supervisor (core/src/spawn.h), which runs the hook: a loop on its own thread, as in
// serve, up for the first test that needs it and down at the end.
static cb_loop *g_loop;
static cb_spawner *g_sp;
static pthread_t g_loop_th;

static void *loop_main(void *ud) {
    (void)ud;
    (void)cb_loop_run(g_loop);
    return NULL;
}

static void spawner_up(void) {
    if (g_sp) return;
    g_loop = cb_loop_new();
    g_sp = g_loop ? cb_spawner_new(g_loop) : NULL;
    T_CHECK(g_sp != NULL);
    T_EQ_INT(pthread_create(&g_loop_th, NULL, loop_main, NULL), 0);
}

static void spawner_down(void) {
    if (!g_sp) return;
    cb_loop_stop(g_loop);
    pthread_join(g_loop_th, NULL);
    cb_spawner_free(g_sp);
    cb_loop_free(g_loop);
    g_sp = NULL;
}

static void fresh(void) {
    T_EQ_INT(tp_tempdir(g_dir, sizeof g_dir), 0);   // each test its own, removed at exit
    snprintf(g_place, sizeof g_place, "%s/place", g_dir);
    T_EQ_INT(mkdir(g_place, 0700), 0);
    snprintf(g_db, sizeof g_db, "%s/db/cbase.sqlite", g_dir);
    char d[300];
    snprintf(d, sizeof d, "%s/db", g_dir);
    T_EQ_INT(mkdir(d, 0700), 0);
}

static bool exists(const char *fmt, const char *a, const char *b) {
    char p[1100];
    snprintf(p, sizeof p, fmt, a, b);
    return access(p, F_OK) == 0;
}

static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    char *s = calloc(1, 65536);
    if (f) { size_t n = fread(s, 1, 65535, f); s[n] = 0; fclose(f); }
    return s;
}

static void write_file(const char *path, const char *text, mode_t mode) {
    FILE *f = fopen(path, "wb");
    T_CHECK(f != NULL);
    if (f) { fputs(text, f); fclose(f); }
    (void)chmod(path, mode);
}

static void put_text(const cb_blob *b, const char *key, const char *text) {
    char src[400];
    snprintf(src, sizeof src, "%s/src.tmp", g_dir);
    write_file(src, text, 0600);
    T_EQ_INT(b->put(b->ud, key, src), CB_OK);
}

static char *get_text(const cb_blob *b, const char *key, int *rc) {
    char dst[400];
    snprintf(dst, sizeof dst, "%s/dst.tmp", g_dir);
    (void)unlink(dst);
    *rc = b->get(b->ud, key, dst);
    return slurp(dst);
}

// ---- the directory blob ---------------------------------------------------------------------

static void the_directory_blob_round_trips(void) {
    fresh();
    cb_blob b;
    T_EQ_INT(cb_blob_dir_open(g_place, g_db, &b), CB_OK);
    put_text(&b, "cbase/latest.sqlite", "one");
    put_text(&b, "cbase/latest.sqlite.daily/2026-12-03", "daily");
    int rc;
    char *s = get_text(&b, "cbase/latest.sqlite", &rc);
    T_EQ_INT(rc, CB_OK);
    T_EQ_STR(s, "one");
    free(s);
    put_text(&b, "cbase/latest.sqlite", "two");   // replaced as a whole
    s = get_text(&b, "cbase/latest.sqlite", &rc);
    T_EQ_STR(s, "two");
    free(s);
    s = get_text(&b, "cbase/latest.sqlite.daily/2026-12-03", &rc);
    T_EQ_STR(s, "daily");
    free(s);
    s = get_text(&b, "cbase/none", &rc);
    T_EQ_INT(rc, CB_E_NOT_FOUND);
    free(s);
    T_CHECK(b.del != NULL);
    T_EQ_INT(b.del(b.ud, "cbase/latest.sqlite.daily/2026-12-03"), CB_OK);
    T_CHECK(!exists("%s/cbase/latest.sqlite.daily/2026-12-03%s", g_place, ""));
    T_EQ_INT(b.del(b.ud, "cbase/latest.sqlite.daily/2026-12-03"), CB_OK);   // none left is not an error
    T_CHECK(exists("%s/cbase/latest.sqlite%s", g_place, ""));
    // The directories a put made are the owner's alone, and no temporary file is left.
    char p[600];
    snprintf(p, sizeof p, "%s/cbase", g_place);
    struct stat st;
    T_EQ_INT(stat(p, &st), 0);
    T_EQ_INT(st.st_mode & 0777, 0700);
    snprintf(p, sizeof p, "%s/cbase/latest.sqlite", g_place);
    T_EQ_INT(stat(p, &st), 0);
    T_EQ_INT(st.st_mode & 077, 0);
    char cmd[700];
    snprintf(cmd, sizeof cmd, "test -z \"$(ls %s/cbase | grep -v '^latest.sqlite')\"", g_place);
    T_EQ_INT(system(cmd), 0);
    if (b.close) b.close(b.ud);
}

static void a_key_cannot_leave_the_directory(void) {
    fresh();
    cb_blob b;
    T_EQ_INT(cb_blob_dir_open(g_place, g_db, &b), CB_OK);
    static const char *const BAD[] = { "../x", "a/../x", "/abs", "a//b", "a/./b", "", ".", "a/", "a/.." };
    char src[400], dst[400];
    snprintf(src, sizeof src, "%s/src.tmp", g_dir);
    snprintf(dst, sizeof dst, "%s/dst.tmp", g_dir);
    write_file(src, "x", 0600);
    for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++) {
        T_EQ_INT(b.put(b.ud, BAD[i], src), CB_E_INVALID);
        T_EQ_INT(b.get(b.ud, BAD[i], dst), CB_E_INVALID);
        T_EQ_INT(b.del(b.ud, BAD[i]), CB_E_INVALID);
    }
    T_CHECK(!exists("%s/../x%s", g_place, ""));
    char out[64];
    T_EQ_INT(cb_blob_dir_key_path("/r", "a/b", out, sizeof out), CB_OK);
    T_EQ_STR(out, "/r/a/b");
    T_EQ_INT(cb_blob_dir_key_path("/r", "a/b", out, 5), CB_E_INVALID);   // does not fit
    if (b.close) b.close(b.ud);
}

static int failing_rename(const char *from, const char *to) {
    (void)from, (void)to;
    errno = EIO;
    return -1;
}

static void a_crash_before_the_rename_leaves_the_old_object(void) {
    fresh();
    cb_blob b;
    T_EQ_INT(cb_blob_dir_open(g_place, g_db, &b), CB_OK);
    put_text(&b, "k", "old");
    char src[400];
    snprintf(src, sizeof src, "%s/src.tmp", g_dir);
    write_file(src, "new", 0600);
    cb_blob_dir_rename = failing_rename;
    T_EQ_INT(b.put(b.ud, "k", src), CB_E_IO);
    cb_blob_dir_rename = NULL;
    int rc;
    char *s = get_text(&b, "k", &rc);
    T_EQ_STR(s, "old");   // the old object is whole
    free(s);
    char cmd[700];
    snprintf(cmd, sizeof cmd, "test $(ls %s | wc -l) -eq 1", g_place);   // and no temporary file stays
    T_EQ_INT(system(cmd), 0);
    // A first put that fails leaves no object at all.
    cb_blob_dir_rename = failing_rename;
    T_EQ_INT(b.put(b.ud, "fresh", src), CB_E_IO);
    cb_blob_dir_rename = NULL;
    s = get_text(&b, "fresh", &rc);
    T_EQ_INT(rc, CB_E_NOT_FOUND);
    free(s);
    T_EQ_INT(b.put(b.ud, "k", src), CB_OK);   // and the place works again
    if (b.close) b.close(b.ud);
}

static void a_directory_that_is_not_safe_is_refused(void) {
    fresh();
    cb_blob b;
    char p[600];
    snprintf(p, sizeof p, "%s/missing", g_dir);
    T_EQ_INT(cb_blob_dir_open(p, g_db, &b), CB_E_NOT_FOUND);
    // The log line comes before the answer and must not change it: with stderr closed its write fails and
    // leaves errno at EBADF.
    const int saved_err = dup(2);
    T_CHECK(saved_err >= 0);
    close(2);
    const int rc_closed = cb_blob_dir_open(p, g_db, &b);
    T_CHECK(dup2(saved_err, 2) == 2);
    close(saved_err);
    clearerr(stderr);   // the failed write left stderr's error flag set, and macOS's stdio then drops every later line
    T_EQ_INT(rc_closed, CB_E_NOT_FOUND);
    snprintf(p, sizeof p, "%s/afile", g_dir);
    write_file(p, "x", 0600);
    T_EQ_INT(cb_blob_dir_open(p, g_db, &b), CB_E_INVALID);
    T_EQ_INT(cb_blob_dir_open("", g_db, &b), CB_E_INVALID);
    T_EQ_INT(chmod(g_place, 0770), 0);   // group-writable
    T_EQ_INT(cb_blob_dir_open(g_place, g_db, &b), CB_E_INVALID);
    T_EQ_INT(chmod(g_place, 0702), 0);   // world-writable
    T_EQ_INT(cb_blob_dir_open(g_place, g_db, &b), CB_E_INVALID);
    T_EQ_INT(chmod(g_place, 0755), 0);   // readable by others is fine: only the owner writes
    T_EQ_INT(cb_blob_dir_open(g_place, g_db, &b), CB_OK);
    if (b.close) b.close(b.ud);
    T_EQ_INT(chmod(g_place, 0700), 0);
    // The database's own directory is not a place for its backup.
    char dbdir[300];
    snprintf(dbdir, sizeof dbdir, "%s/db", g_dir);
    T_EQ_INT(cb_blob_dir_open(dbdir, g_db, &b), CB_E_INVALID);
    snprintf(p, sizeof p, "%s/db/../db", g_dir);   // the same directory by another name
    T_EQ_INT(cb_blob_dir_open(p, g_db, &b), CB_E_INVALID);
    // A directory of another user: root's /usr when this process is not root, else a directory given away.
    if (geteuid() == 0) {
        T_EQ_INT(chown(g_place, 12345, (gid_t)-1), 0);
        T_EQ_INT(cb_blob_dir_open(g_place, g_db, &b), CB_E_INVALID);
        T_EQ_INT(chown(g_place, 0, (gid_t)-1), 0);
    } else {
        T_EQ_INT(cb_blob_dir_open("/usr", g_db, &b), CB_E_INVALID);
    }
    T_EQ_INT(cb_blob_dir_open(g_place, g_db, &b), CB_OK);
    if (b.close) b.close(b.ud);
}

// ---- a backup with a clock, and a place that fails on demand -------------------------------

static int64_t g_now;
static int64_t clock_now(void *ud) { (void)ud; return g_now; }

static int g_fail_put, g_dels, g_latest_puts;
static cb_blob g_inner;
// g_fail_put 1: every put fails; 2: only a daily copy's.
static int w_put(void *ud, const char *key, const char *path) {
    (void)ud;
    if (g_fail_put == 1 || (g_fail_put == 2 && strstr(key, ".daily/"))) return CB_E_IO;
    if (!strstr(key, ".daily/")) g_latest_puts++;
    return g_inner.put(g_inner.ud, key, path);
}
static int w_get(void *ud, const char *key, const char *path) { (void)ud; return g_inner.get(g_inner.ud, key, path); }
static int w_del(void *ud, const char *key) { (void)ud; g_dels++; return g_inner.del(g_inner.ud, key); }

// The wall-clock ms of a UTC date and time, through the clock's own reader (no zone, no mktime).
static int64_t at(int y, int m, int d, int hh, int mm, int ss, int ms) {
    char t[48];
    snprintf(t, sizeof t, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", y, m, d, hh, mm, ss, ms);
    int64_t out = 0;
    T_EQ_INT(cb_iso8601_parse(t, strlen(t), &out), CB_OK);
    return out;
}

typedef struct {
    cb_store *st;
    cb_config cfg;
    cb_ctx ctx;
    cb_blob blob;
    cb_backup *b;
    int n;
} rig;

static void put_item(cb_store *st, const char *pk) {
    cb_signin_fails f = { .n = 1 };
    T_EQ_INT(CB_STORE_CALL(st, signin_fails_put, pk, &f, 0), CB_OK);
}

static void rig_open(rig *r, cb_backup_opts o, bool with_del) {
    memset(r, 0, sizeof *r);
    g_fail_put = g_dels = g_latest_puts = 0;
    T_EQ_INT(cb_blob_dir_open(g_place, g_db, &g_inner), CB_OK);
    r->blob = (cb_blob){ .put = w_put, .get = w_get, .del = with_del ? w_del : NULL };
    T_EQ_INT(t_open_sqlite(g_db, &r->st), CB_OK);
    snprintf(r->cfg.db_path, sizeof r->cfg.db_path, "%s", g_db);
    r->ctx.cfg = &r->cfg;
    r->ctx.store = r->st;
    spawner_up();
    r->ctx.spawner = g_sp;
    r->b = cb_backup_start(&r->ctx, &r->blob, "cbase/latest.sqlite", 0);
    T_CHECK(r->b != NULL);
    o.now_ms = clock_now;
    if (!o.dir) o.dir = g_place;
    cb_backup_configure(r->b, &o);
}

static void rig_close(rig *r) {
    cb_backup_stop(r->b);
    cb_store_close(r->st);
    if (g_inner.close) g_inner.close(g_inner.ud);
}

// A change, then a backup, at `now`.
static int step(rig *r, int64_t now) {
    char pk[24];
    snprintf(pk, sizeof pk, "p%d", r->n++);
    put_item(r->st, pk);
    g_now = now;
    return cb_backup_once(r->b);
}

static bool daily_exists(const char *date) {
    return exists("%s/cbase/latest.sqlite.daily/%s", g_place, date);
}

static int count_rows(const char *path, const char *sql) {
    sqlite3 *db = NULL;
    int n = -1;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK) {
        sqlite3_stmt *s = NULL;
        if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW) n = sqlite3_column_int(s, 0);
        sqlite3_finalize(s);
    }
    sqlite3_close(db);
    return n;
}

// ---- dailies --------------------------------------------------------------------------------

static void three_days_keep_one_daily_each(void) {
    fresh();
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14 }, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    T_EQ_INT(step(&r, at(2026, 12, 1, 15, 0, 0, 0)), 1);   // a second backup the same day
    T_EQ_INT(step(&r, at(2026, 12, 2, 9, 0, 0, 0)), 1);
    T_EQ_INT(step(&r, at(2026, 12, 3, 9, 0, 0, 0)), 1);
    T_CHECK(daily_exists("2026-12-01"));
    T_CHECK(daily_exists("2026-12-02"));
    T_CHECK(daily_exists("2026-12-03"));
    cb_backup_status s;
    cb_backup_get_status(r.b, &s);
    T_EQ_INT(s.dailies, 3);   // one per day, not one per backup
    T_EQ_INT(s.ok, 4);
    // The daily is the database as of the day's first backup: the second backup's row is not in it.
    char p[700];
    snprintf(p, sizeof p, "%s/cbase/latest.sqlite.daily/2026-12-01", g_place);
    T_EQ_INT(count_rows(p, "SELECT count(*) FROM signin_fails WHERE email LIKE 'p%'"), 1);
    snprintf(p, sizeof p, "%s/cbase/latest.sqlite", g_place);
    T_EQ_INT(count_rows(p, "SELECT count(*) FROM signin_fails WHERE email LIKE 'p%'"), 4);
    // Nothing changed, the same day: nothing is sent.
    g_now = at(2026, 12, 3, 20, 0, 0, 0);
    T_EQ_INT(cb_backup_once(r.b), 0);
    rig_close(&r);
}

static void a_quiet_day_still_keeps_its_daily(void) {
    fresh();
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14 }, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    g_now = at(2026, 12, 2, 10, 0, 0, 0);   // no change since: the day's daily is still made
    const int puts = g_latest_puts;
    T_EQ_INT(cb_backup_once(r.b), 1);
    T_CHECK(daily_exists("2026-12-02"));
    T_EQ_INT(g_latest_puts, puts);   // the latest object was not sent again: it is what the daily holds
    T_EQ_INT(cb_backup_once(r.b), 0);
    rig_close(&r);
}

static void the_oldest_daily_is_deleted_past_keep_days(void) {
    fresh();
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 2 }, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    T_EQ_INT(step(&r, at(2026, 12, 2, 10, 0, 0, 0)), 1);
    T_CHECK(daily_exists("2026-12-01") && daily_exists("2026-12-02"));
    T_EQ_INT(step(&r, at(2026, 12, 3, 10, 0, 0, 0)), 1);
    T_CHECK(!daily_exists("2026-12-01"));   // three days back, with two kept
    T_CHECK(daily_exists("2026-12-02") && daily_exists("2026-12-03"));
    // One left over from before a restart (older than the day that just aged out) goes too.
    cb_blob b;
    T_EQ_INT(cb_blob_dir_open(g_place, g_db, &b), CB_OK);
    put_text(&b, "cbase/latest.sqlite.daily/2026-11-20", "old");
    T_EQ_INT(step(&r, at(2026, 12, 4, 10, 0, 0, 0)), 1);
    T_CHECK(!daily_exists("2026-11-20"));
    T_CHECK(!daily_exists("2026-12-02"));
    T_CHECK(daily_exists("2026-12-03") && daily_exists("2026-12-04"));
    // A month boundary counts days, not months.
    T_EQ_INT(step(&r, at(2026, 12, 30, 10, 0, 0, 0)), 1);
    T_EQ_INT(step(&r, at(2026, 12, 31, 10, 0, 0, 0)), 1);
    T_EQ_INT(step(&r, at(2027, 1, 1, 10, 0, 0, 0)), 1);
    T_CHECK(!daily_exists("2026-12-30"));
    T_CHECK(daily_exists("2026-12-31") && daily_exists("2027-01-01"));
    if (b.close) b.close(b.ud);
    rig_close(&r);
}

static void a_place_without_del_keeps_them_and_says_so_once(void) {
    fresh();
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 1 }, false);
    const uint64_t seq = cb_log_last_seq();
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    T_EQ_INT(step(&r, at(2026, 12, 2, 10, 0, 0, 0)), 1);
    T_EQ_INT(step(&r, at(2026, 12, 3, 10, 0, 0, 0)), 1);
    T_CHECK(daily_exists("2026-12-01") && daily_exists("2026-12-02") && daily_exists("2026-12-03"));
    cb_log_entry e[64];
    size_t n = cb_log_read(seq, CB_LOG_WARN, e, 64);
    int said = 0;
    for (size_t i = 0; i < n; i++) if (strstr(e[i].msg, "cannot delete")) said++;
    T_EQ_INT(said, 1);
    rig_close(&r);
}

static void a_day_of_failures_keeps_no_daily(void) {
    fresh();
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14 }, true);
    g_fail_put = 1;
    T_CHECK(step(&r, at(2026, 12, 1, 10, 0, 0, 0)) < 0);
    T_CHECK(step(&r, at(2026, 12, 1, 22, 0, 0, 0)) < 0);
    T_CHECK(!daily_exists("2026-12-01"));
    cb_backup_status s;
    cb_backup_get_status(r.b, &s);
    T_EQ_INT(s.dailies, 0);
    T_EQ_INT(s.failed, 2);
    g_fail_put = 0;
    T_EQ_INT(step(&r, at(2026, 12, 2, 1, 0, 0, 0)), 1);
    T_CHECK(!daily_exists("2026-12-01"));   // the failed day stays without one
    T_CHECK(daily_exists("2026-12-02"));
    // A failure of the daily's own put after the latest went up does not count the day as kept.
    rig_close(&r);
}

static void the_day_is_the_utc_day(void) {
    fresh();
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14 }, true);
    T_EQ_INT(step(&r, at(2026, 12, 3, 23, 59, 59, 999)), 1);
    T_CHECK(daily_exists("2026-12-03") && !daily_exists("2026-12-04"));
    T_EQ_INT(step(&r, at(2026, 12, 4, 0, 0, 0, 0)), 1);   // one ms later: the next day
    T_CHECK(daily_exists("2026-12-04"));
    T_EQ_INT(step(&r, at(2026, 12, 4, 23, 59, 59, 999)), 1);
    T_CHECK(!daily_exists("2026-12-05"));
    rig_close(&r);
}

// A clock that steps back must not rewrite an earlier day's daily (a daily is the day's first backup).
static void a_clock_going_back_does_not_overwrite_a_daily(void) {
    fresh();
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14 }, true);
    T_EQ_INT(step(&r, at(2026, 12, 2, 10, 0, 0, 0)), 1);
    T_EQ_INT(step(&r, at(2026, 12, 3, 10, 0, 0, 0)), 1);
    char d2[700], d3[700];
    snprintf(d2, sizeof d2, "%s/cbase/latest.sqlite.daily/2026-12-02", g_place);
    snprintf(d3, sizeof d3, "%s/cbase/latest.sqlite.daily/2026-12-03", g_place);
    const char *const rows = "SELECT count(*) FROM signin_fails WHERE email LIKE 'p%'";
    T_EQ_INT(count_rows(d2, rows), 1);
    T_EQ_INT(count_rows(d3, rows), 2);
    const uint64_t seq = cb_log_last_seq();
    T_EQ_INT(step(&r, at(2026, 12, 2, 20, 0, 0, 0)), 1);   // the clock is a day back: the backup itself still goes up
    T_EQ_INT(step(&r, at(2026, 12, 2, 21, 0, 0, 0)), 1);
    cb_backup_status s;
    cb_backup_get_status(r.b, &s);
    T_EQ_INT(s.dailies, 2);
    T_EQ_INT(count_rows(d2, rows), 1);   // the old daily is intact
    T_EQ_INT(count_rows(d3, rows), 2);
    cb_log_entry e[64];
    size_t n = cb_log_read(seq, CB_LOG_WARN, e, 64);
    int said = 0;
    for (size_t i = 0; i < n; i++)
        if (strstr(e[i].msg, "2026-12-03") && strstr(e[i].msg, "behind")) said++;
    T_EQ_INT(said, 1);   // said once, not on every backup
    T_EQ_INT(step(&r, at(2026, 12, 4, 10, 0, 0, 0)), 1);   // once the clock is past the last daily, the day gets its own
    T_CHECK(daily_exists("2026-12-04"));
    rig_close(&r);
}

// A clock that jumps forward must not age out every daily: the sweep is skipped, and said.
static void a_clock_jump_forward_does_not_wipe_the_dailies(void) {
    fresh();
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14 }, true);
    for (int d = 1; d <= 5; d++) T_EQ_INT(step(&r, at(2026, 12, d, 10, 0, 0, 0)), 1);
    const uint64_t seq = cb_log_last_seq();
    T_EQ_INT(step(&r, at(2026, 12, 25, 10, 0, 0, 0)), 1);   // twenty days on
    for (int d = 1; d <= 5; d++) {
        char date[48];
        snprintf(date, sizeof date, "2026-12-%02d", d);
        T_CHECK(daily_exists(date));
    }
    T_CHECK(daily_exists("2026-12-25"));
    cb_log_entry e[64];
    size_t n = cb_log_read(seq, CB_LOG_WARN, e, 64);
    bool said = false;
    for (size_t i = 0; i < n; i++)
        if (strstr(e[i].msg, "2026-12-05") && strstr(e[i].msg, "2026-12-25")) said = true;
    T_CHECK(said);
    rig_close(&r);
}

// The sweep is skipped for a gap of more than two days, not for two.
static void the_sweep_skips_a_gap_of_more_than_two_days_only(void) {
    fresh();
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 3 }, true);
    for (int d = 1; d <= 3; d++) T_EQ_INT(step(&r, at(2026, 12, d, 10, 0, 0, 0)), 1);
    T_EQ_INT(step(&r, at(2026, 12, 5, 10, 0, 0, 0)), 1);   // two days on: swept as usual
    T_CHECK(!daily_exists("2026-12-02") && !daily_exists("2026-12-01"));
    T_CHECK(daily_exists("2026-12-03") && daily_exists("2026-12-05"));
    T_EQ_INT(step(&r, at(2026, 12, 8, 10, 0, 0, 0)), 1);   // three days on: not swept
    T_CHECK(daily_exists("2026-12-03") && daily_exists("2026-12-05") && daily_exists("2026-12-08"));
    T_EQ_INT(step(&r, at(2026, 12, 9, 10, 0, 0, 0)), 1);   // the next day is
    T_CHECK(!daily_exists("2026-12-03") && !daily_exists("2026-12-05"));
    rig_close(&r);
}

static void no_keep_days_keeps_no_dailies(void) {
    fresh();
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 0 }, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    T_CHECK(!exists("%s/cbase/latest.sqlite.daily%s", g_place, ""));
    rig_close(&r);
}

// ---- the hook -------------------------------------------------------------------------------

static char g_hook[400], g_arg[400], g_envf[400], g_count[400];

// A hook that records its argument and environment, writes `err` to stderr, runs `extra`, exits `code`.
static void hook_script(int code, const char *err, const char *extra) {
    snprintf(g_hook, sizeof g_hook, "%s/hook.sh", g_dir);
    snprintf(g_arg, sizeof g_arg, "%s/hook.arg", g_dir);
    snprintf(g_envf, sizeof g_envf, "%s/hook.env", g_dir);
    snprintf(g_count, sizeof g_count, "%s/hook.count", g_dir);
    char body[1800];
    snprintf(body, sizeof body,
             "#!/bin/sh\nprintf '%%s' \"$1\" > '%s'\nenv > '%s'\necho run >> '%s'\necho '%s' >&2\n%s\nexit %d\n",
             g_arg, g_envf, g_count, err, extra, code);
    write_file(g_hook, body, 0700);
}

static int runs(void) {
    char *s = slurp(g_count);
    int n = 0;
    for (char *p = s; (p = strstr(p, "run")); p += 3) n++;
    free(s);
    return n;
}

static void the_hook_runs_after_each_daily_with_its_path(void) {
    fresh();
    hook_script(0, "all well", "");
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14, .hook = g_hook, .hook_timeout_s = 20 }, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    T_EQ_INT(runs(), 1);
    char want[700];
    snprintf(want, sizeof want, "%s/cbase/latest.sqlite.daily/2026-12-01", g_place);
    char *a = slurp(g_arg);
    T_EQ_STR(a, want);
    free(a);
    T_EQ_INT(step(&r, at(2026, 12, 1, 11, 0, 0, 0)), 1);   // not a daily: no hook
    T_EQ_INT(runs(), 1);
    T_EQ_INT(step(&r, at(2026, 12, 2, 11, 0, 0, 0)), 1);
    T_EQ_INT(runs(), 2);
    cb_backup_status s;
    cb_backup_get_status(r.b, &s);
    T_EQ_INT(s.offsite_ok, 2);
    T_EQ_INT(s.offsite_failed, 0);
    T_CHECK(s.last_hook_ms == at(2026, 12, 2, 11, 0, 0, 0));   // the last run, and how it ended
    T_CHECK(s.last_hook_ok);
    T_EQ_INT(s.last_hook_exit, 0);
    rig_close(&r);
}

static void a_bucket_place_hands_the_hook_the_key(void) {
    fresh();
    hook_script(0, "", "");
    rig r;
    // dir NULL in the options means the rig's place; a bucket is told by dir "".
    rig_open(&r, (cb_backup_opts){ .keep_days = 14, .hook = g_hook, .hook_timeout_s = 20, .dir = "" }, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    char *a = slurp(g_arg);
    T_EQ_STR(a, "cbase/latest.sqlite.daily/2026-12-01");
    free(a);
    rig_close(&r);
}

static void a_failing_hook_is_a_failed_off_site_step_not_a_failed_backup(void) {
    fresh();
    hook_script(3, "disk full on the far side", "");
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14, .hook = g_hook, .hook_timeout_s = 20 }, true);
    const uint64_t seq = cb_log_last_seq();
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);   // the backup itself succeeded
    T_CHECK(daily_exists("2026-12-01"));
    cb_backup_status s;
    cb_backup_get_status(r.b, &s);
    T_EQ_INT(s.ok, 1);
    T_EQ_INT(s.failed, 0);
    T_EQ_INT(s.offsite_failed, 1);
    T_EQ_INT(s.offsite_ok, 0);
    T_CHECK(s.last_fail_ms == at(2026, 12, 1, 10, 0, 0, 0));
    T_CHECK(strstr(s.last_fail_reason, "off-site") != NULL);
    cb_log_entry e[64];
    size_t n = cb_log_read(seq, CB_LOG_INFO, e, 64);
    bool status = false, tail = false;
    for (size_t i = 0; i < n; i++) {
        if (strstr(e[i].msg, "disk full on the far side") && strstr(e[i].msg, "status 3")) tail = true;
        if (strstr(e[i].msg, "off-site failed=1")) status = true;
    }
    T_CHECK(tail);     // the exit status and the last lines of stderr are logged
    T_CHECK(status);
    rig_close(&r);
}

// The hook sees the descriptors spawn.h gives it and no other: a file the server holds open without
// close-on-exec (a library that forgot it) is not there.
static void a_descriptor_open_in_the_server_is_not_in_the_hook(void) {
    fresh();
    char leak[400], seen[400], extra[900];
    snprintf(leak, sizeof leak, "%s/leak.marker", g_dir);
    snprintf(seen, sizeof seen, "%s/hook.fd", g_dir);
    const int fd = open(leak, O_WRONLY | O_CREAT, 0600);
    T_CHECK(fd >= 0);
    T_CHECK((fcntl(fd, F_GETFD) & FD_CLOEXEC) == 0);
    char num[16];
    snprintf(num, sizeof num, "%d", fd);
    setenv("UNIT_BACKUP_FD", num, 1);
    snprintf(extra, sizeof extra, "if [ -e \"/dev/fd/$UNIT_BACKUP_FD\" ]; then echo open; else echo closed; fi > '%s'", seen);
    hook_script(0, "", extra);
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14, .hook = g_hook, .hook_timeout_s = 20 }, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    T_EQ_INT(runs(), 1);
    char *f = slurp(seen);
    T_EQ_STR(f, "closed\n");
    free(f);
    rig_close(&r);
    close(fd);
    unsetenv("UNIT_BACKUP_FD");
}

static void a_hook_that_runs_too_long_is_killed(void) {
    fresh();
    char flag[400];
    snprintf(flag, sizeof flag, "%s/child.alive", g_dir);
    char extra[600];
    // A child that outlives the script unless the whole group is killed, and holds stderr open.
    snprintf(extra, sizeof extra, "(sleep 2; echo alive > '%s') &\nsleep 30", flag);
    hook_script(0, "started", extra);
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14, .hook = g_hook, .hook_timeout_s = 1 }, true);
    int64_t t0 = (int64_t)time(NULL);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    T_CHECK((int64_t)time(NULL) - t0 < 6);
    cb_backup_status s;
    cb_backup_get_status(r.b, &s);
    T_EQ_INT(s.offsite_failed, 1);
    T_CHECK(strstr(s.last_fail_reason, "timed out") != NULL);
    sleep(3);
    T_CHECK(!exists("%s/child.alive%s", g_dir, ""));   // the child did not outlive its group
    rig_close(&r);
}

static void the_hook_gets_no_secrets_and_no_shell(void) {
    fresh();
    setenv("CBASE_JWT_SECRET", "jwt-secret-value", 1);
    setenv("CBASE_ADMIN_TOKEN", "admin-token-value", 1);
    setenv("CBASE_APPLE_PRIVATE_KEY", "apple-key-value", 1);
    setenv("CBASE_OTHER_SECRET", "other-secret-value", 1);
    setenv("CBASE_SOME_KEY", "some-key-value", 1);
    setenv("CBASE_PLAIN", "plain-value", 1);
    setenv("AWS_SECRET_ACCESS_KEY", "aws-secret-value", 1);
    setenv("AWS_SESSION_TOKEN", "aws-session-value", 1);
    setenv("STRIPE_SECRET_KEY", "stripe-secret-value", 1);
    setenv("DB_PASSWORD", "db-password-value", 1);
    setenv("AWS_PROFILE", "backup-profile", 1);
    setenv("AWS_REGION", "eu-north-1", 1);
    setenv("UNIT_BACKUP_MARK", "mark-value", 1);
    hook_script(0, "", "");
    // A place whose path has a space and a semicolon: a shell would split or run it.
    char odd[400];
    snprintf(odd, sizeof odd, "%s/a b; touch pwned", g_dir);
    T_EQ_INT(mkdir(odd, 0700), 0);
    char saved[sizeof g_place];
    snprintf(saved, sizeof saved, "%s", g_place);
    snprintf(g_place, sizeof g_place, "%s", odd);
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14, .hook = g_hook, .hook_timeout_s = 20 }, true);
    char cwd[512];
    T_CHECK(getcwd(cwd, sizeof cwd) != NULL);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    char want[900];
    snprintf(want, sizeof want, "%s/cbase/latest.sqlite.daily/2026-12-01", odd);
    char *a = slurp(g_arg);
    T_EQ_STR(a, want);   // one argument, whole
    free(a);
    char *e = slurp(g_envf);
    T_CHECK(strstr(e, "UNIT_BACKUP_MARK=mark-value") != NULL);   // the rest of the environment is passed
    T_CHECK(strstr(e, "AWS_PROFILE=backup-profile") != NULL);   // the hook's own settings pass
    T_CHECK(strstr(e, "AWS_REGION=eu-north-1") != NULL);
    T_CHECK(strstr(e, "PATH=") != NULL);
    T_CHECK(strstr(e, "CBASE_PLAIN") == NULL && strstr(e, "plain-value") == NULL);   // every CBASE_ name is withheld
    T_CHECK(strstr(e, "AWS_SECRET_ACCESS_KEY") == NULL && strstr(e, "aws-secret-value") == NULL);
    T_CHECK(strstr(e, "AWS_SESSION_TOKEN") == NULL && strstr(e, "aws-session-value") == NULL);
    T_CHECK(strstr(e, "STRIPE_SECRET_KEY") == NULL && strstr(e, "stripe-secret-value") == NULL);
    T_CHECK(strstr(e, "DB_PASSWORD") == NULL && strstr(e, "db-password-value") == NULL);
    T_CHECK(strstr(e, "CBASE_JWT_SECRET") == NULL && strstr(e, "jwt-secret-value") == NULL);
    T_CHECK(strstr(e, "CBASE_ADMIN_TOKEN") == NULL && strstr(e, "admin-token-value") == NULL);
    T_CHECK(strstr(e, "CBASE_APPLE_PRIVATE_KEY") == NULL && strstr(e, "apple-key-value") == NULL);
    T_CHECK(strstr(e, "CBASE_OTHER_SECRET") == NULL && strstr(e, "other-secret-value") == NULL);
    T_CHECK(strstr(e, "CBASE_SOME_KEY") == NULL && strstr(e, "some-key-value") == NULL);
    free(e);
    T_CHECK(!exists("%s/pwned%s", cwd, ""));
    T_CHECK(!exists("%s/pwned%s", g_dir, ""));
    T_CHECK(!exists("%s/pwned%s", odd, ""));
    rig_close(&r);
    snprintf(g_place, sizeof g_place, "%s", saved);
    unsetenv("CBASE_JWT_SECRET"), unsetenv("CBASE_ADMIN_TOKEN"), unsetenv("CBASE_APPLE_PRIVATE_KEY");
    unsetenv("CBASE_OTHER_SECRET"), unsetenv("CBASE_SOME_KEY"), unsetenv("CBASE_PLAIN"), unsetenv("UNIT_BACKUP_MARK");
    unsetenv("AWS_SECRET_ACCESS_KEY"), unsetenv("AWS_SESSION_TOKEN"), unsetenv("STRIPE_SECRET_KEY"), unsetenv("DB_PASSWORD");
    unsetenv("AWS_PROFILE"), unsetenv("AWS_REGION");
}

static void the_withheld_names(void) {
    // Every name that starts with CBASE_.
    T_CHECK(cb_hook_env_withheld("CBASE_JWT_SECRET"));
    T_CHECK(cb_hook_env_withheld("CBASE_PLAIN"));
    T_CHECK(cb_hook_env_withheld("CBASE_KEYBOARD"));
    T_CHECK(cb_hook_env_withheld("CBASE_BACKUP_DIR"));
    T_CHECK(cb_hook_env_withheld("CBASE_"));
    // Every name that ends with _SECRET, _KEY, _TOKEN or _PASSWORD.
    T_CHECK(cb_hook_env_withheld("FOO_SECRET"));
    T_CHECK(cb_hook_env_withheld("FOO_KEY"));
    T_CHECK(cb_hook_env_withheld("FOO_TOKEN"));
    T_CHECK(cb_hook_env_withheld("FOO_PASSWORD"));
    T_CHECK(cb_hook_env_withheld("AWS_SECRET_ACCESS_KEY"));
    T_CHECK(cb_hook_env_withheld("AWS_SESSION_TOKEN"));
    T_CHECK(cb_hook_env_withheld("STRIPE_SECRET_KEY"));
    T_CHECK(cb_hook_env_withheld("DB_PASSWORD"));
    // The rest passes.
    T_CHECK(!cb_hook_env_withheld("PATH"));
    T_CHECK(!cb_hook_env_withheld("HOME"));
    T_CHECK(!cb_hook_env_withheld("LANG"));
    T_CHECK(!cb_hook_env_withheld("AWS_PROFILE"));
    T_CHECK(!cb_hook_env_withheld("AWS_REGION"));
    T_CHECK(!cb_hook_env_withheld("SECRETARY"));
    T_CHECK(!cb_hook_env_withheld("TOKEN_COUNT"));
    T_CHECK(!cb_hook_env_withheld("MONKEY"));   // ends with KEY, not _KEY
    T_CHECK(!cb_hook_env_withheld("KEY"));
    T_CHECK(!cb_hook_env_withheld("CBASE"));   // no underscore
    T_CHECK(!cb_hook_env_withheld("XCBASE_Y"));
}

static void a_hook_that_does_not_start_is_a_failed_step(void) {
    spawner_up();
    cb_hook_result hr;
    T_EQ_INT(cb_hook_run(g_sp, "/nonexistent/hook", "x", 5, &hr), CB_E_IO);
    T_EQ_INT(hr.status, -1);
    T_CHECK(!hr.timed_out);
    // A long stderr keeps its last lines only.
    fresh();
    char extra[300];
    snprintf(extra, sizeof extra, "i=0; while [ $i -lt 400 ]; do echo \"line $i\" >&2; i=$((i+1)); done");
    hook_script(0, "", extra);
    T_EQ_INT(cb_hook_run(g_sp, g_hook, "x", 20, &hr), CB_OK);
    T_EQ_INT(hr.status, 0);
    T_CHECK(strstr(hr.tail, "line 399") != NULL);
    T_CHECK(strstr(hr.tail, "line 0\n") == NULL);
    T_CHECK(strncmp(hr.tail, "line ", 5) == 0);   // it starts at a line, not in the middle of one
    T_CHECK(strlen(hr.tail) < sizeof hr.tail);
}

// ---- the check-in ---------------------------------------------------------------------------

static char g_reqs[16][160];
static int g_nreq, g_ping_status;

static tls_action ping_handler(const cb_buf *req, cb_buf *resp, void *ud) {
    (void)ud;
    if (g_nreq < 16) {
        const char *e = memchr(req->p, '\r', req->len);
        size_t n = e ? (size_t)(e - (const char *)req->p) : req->len;
        if (n > 159) n = 159;
        memcpy(g_reqs[g_nreq], req->p, n);
        g_reqs[g_nreq][n] = 0;
    }
    g_nreq++;
    cb_buf_printf(resp, "HTTP/1.1 %d X\r\nContent-Length: 2\r\n\r\nOK", g_ping_status);
    return TLS_KEEP;
}

static void a_check_in_follows_success_and_failure(void) {
    fresh();
    g_nreq = 0;
    g_ping_status = 200;
    tls_srv s;
    T_EQ_INT(tls_srv_start(&s, ping_handler, NULL), 0);
    T_EQ_INT(cb_https_set_ca_file(s.ca_file), CB_OK);
    char url[200];
    snprintf(url, sizeof url, "https://localhost:%d/abc-123", s.port);
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14, .ping_url = url }, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    T_EQ_INT(g_nreq, 1);
    T_EQ_STR(g_reqs[0], "POST /abc-123 HTTP/1.1");
    T_EQ_INT(step(&r, at(2026, 12, 1, 11, 0, 0, 0)), 1);   // not a daily: no check-in
    T_EQ_INT(g_nreq, 1);
    g_fail_put = 1;
    T_CHECK(step(&r, at(2026, 12, 2, 10, 0, 0, 0)) < 0);
    T_EQ_INT(g_nreq, 2);
    T_EQ_STR(g_reqs[1], "POST /abc-123/fail HTTP/1.1");
    // A run of failures is told once, then now and then, not every tick.
    for (int i = 0; i < 8; i++) T_CHECK(step(&r, at(2026, 12, 2, 11 + i, 0, 0, 0)) < 0);
    T_EQ_INT(g_nreq, 2);
    T_CHECK(step(&r, at(2026, 12, 2, 20, 0, 0, 0)) < 0);   // the tenth in a row
    T_EQ_INT(g_nreq, 3);
    T_EQ_STR(g_reqs[2], "POST /abc-123/fail HTTP/1.1");
    g_fail_put = 0;
    T_EQ_INT(step(&r, at(2026, 12, 2, 21, 0, 0, 0)), 1);   // the day's daily at last
    T_EQ_INT(g_nreq, 4);
    T_EQ_STR(g_reqs[3], "POST /abc-123 HTTP/1.1");
    T_EQ_INT(step(&r, at(2026, 12, 2, 21, 30, 0, 0)), 1);   // nothing owed after a success: no check-in
    T_EQ_INT(g_nreq, 4);
    // A failure after a success is a new run: told again.
    g_fail_put = 1;
    T_CHECK(step(&r, at(2026, 12, 2, 22, 0, 0, 0)) < 0);
    g_fail_put = 0;
    T_EQ_INT(g_nreq, 5);
    T_EQ_STR(g_reqs[4], "POST /abc-123/fail HTTP/1.1");
    // The next success tells the check it recovered, though the day's daily is already done.
    T_EQ_INT(step(&r, at(2026, 12, 2, 23, 0, 0, 0)), 1);
    T_EQ_INT(g_nreq, 6);
    T_EQ_STR(g_reqs[5], "POST /abc-123 HTTP/1.1");
    T_EQ_INT(step(&r, at(2026, 12, 2, 23, 30, 0, 0)), 1);   // and once, not on every backup
    T_EQ_INT(g_nreq, 6);
    // A check-in the peer refuses is logged and counted by nobody: the backup is whole.
    g_ping_status = 500;
    T_EQ_INT(step(&r, at(2026, 12, 3, 10, 0, 0, 0)), 1);
    rig_close(&r);
    // The URL with a query: the fail path goes before it.
    snprintf(url, sizeof url, "https://localhost:%d/abc-123/?rid=7", s.port);
    g_ping_status = 200;
    g_nreq = 0;
    fresh();
    rig_open(&r, (cb_backup_opts){ .keep_days = 14, .ping_url = url }, true);
    g_fail_put = 1;
    T_CHECK(step(&r, at(2026, 12, 1, 10, 0, 0, 0)) < 0);
    T_EQ_STR(g_reqs[0], "POST /abc-123/fail?rid=7 HTTP/1.1");
    g_fail_put = 0;
    rig_close(&r);
    tls_srv_stop(&s);
}

static void a_failing_hook_pings_fail_and_not_success(void) {
    fresh();
    g_nreq = 0;
    g_ping_status = 200;
    tls_srv s;
    T_EQ_INT(tls_srv_start(&s, ping_handler, NULL), 0);
    T_EQ_INT(cb_https_set_ca_file(s.ca_file), CB_OK);
    char url[200];
    snprintf(url, sizeof url, "https://localhost:%d/hc", s.port);
    hook_script(1, "no", "");
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14, .hook = g_hook, .hook_timeout_s = 20, .ping_url = url }, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    T_EQ_INT(g_nreq, 1);
    T_EQ_STR(g_reqs[0], "POST /hc/fail HTTP/1.1");
    // The day's off-site step failed: a later backup that recovers from a failure does not say all is well.
    g_fail_put = 1;
    T_CHECK(step(&r, at(2026, 12, 1, 11, 0, 0, 0)) < 0);
    T_EQ_INT(g_nreq, 2);
    T_EQ_STR(g_reqs[1], "POST /hc/fail HTTP/1.1");
    g_fail_put = 0;
    T_EQ_INT(step(&r, at(2026, 12, 1, 12, 0, 0, 0)), 1);
    T_EQ_INT(g_nreq, 2);
    rig_close(&r);
    tls_srv_stop(&s);
}

static void a_check_in_that_cannot_connect_does_not_fail_the_backup(void) {
    fresh();
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14, .ping_url = "https://localhost:1/x" }, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    cb_backup_status s;
    cb_backup_get_status(r.b, &s);
    T_EQ_INT(s.ok, 1);
    T_EQ_INT(s.failed, 0);
    rig_close(&r);
}

// A restart on a day that already has its daily keeps no second one, runs no hook and sends no check-in.
static void a_restart_in_the_middle_of_a_day_keeps_one_daily(void) {
    fresh();
    g_nreq = 0;
    g_ping_status = 200;
    tls_srv s;
    T_EQ_INT(tls_srv_start(&s, ping_handler, NULL), 0);
    T_EQ_INT(cb_https_set_ca_file(s.ca_file), CB_OK);
    char url[200];
    snprintf(url, sizeof url, "https://localhost:%d/hc", s.port);
    hook_script(0, "", "");
    rig r;
    cb_backup_opts o = { .keep_days = 14, .hook = g_hook, .hook_timeout_s = 20, .ping_url = url };
    rig_open(&r, o, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    T_EQ_INT(runs(), 1);
    T_EQ_INT(g_nreq, 1);
    char marker[400];
    snprintf(marker, sizeof marker, "%s.backup-daily", g_db);
    char *m = slurp(marker);
    T_CHECK(strncmp(m, "2026-12-01\n", 11) == 0);   // the day first, as a marker of before had it
    T_CHECK(strstr(m, "\nhook_ok=1\n") != NULL);
    T_CHECK(strstr(m, "hook_owed") == NULL);   // the hook ran: nothing is owed
    free(m);
    T_CHECK(!exists("%s.backup-daily.new%s", g_db, ""));
    rig_close(&r);
    // The restart: the marker tells the new process the day's daily and the hook's run.
    rig_open(&r, o, true);
    cb_backup_status st;
    cb_backup_get_status(r.b, &st);
    T_EQ_INT(st.last_daily_ms, at(2026, 12, 1, 10, 0, 0, 0));
    T_EQ_INT(st.last_hook_ms, at(2026, 12, 1, 10, 0, 0, 0));
    T_EQ_INT(step(&r, at(2026, 12, 1, 15, 0, 0, 0)), 1);   // its first backup is a copy, not a daily
    cb_backup_get_status(r.b, &st);
    T_EQ_INT(st.dailies, 0);      // the counts are this process's own
    T_EQ_INT(st.offsite_ok, 0);
    T_EQ_INT(st.last_daily_ms, at(2026, 12, 1, 10, 0, 0, 0));   // the times are the history's
    T_EQ_INT(runs(), 1);
    T_EQ_INT(g_nreq, 1);
    char dp[700];
    snprintf(dp, sizeof dp, "%s/cbase/latest.sqlite.daily/2026-12-01", g_place);
    T_EQ_INT(count_rows(dp, "SELECT count(*) FROM signin_fails WHERE email LIKE 'p%'"), 1);   // the first daily, not rewritten
    T_EQ_INT(step(&r, at(2026, 12, 2, 10, 0, 0, 0)), 1);   // the next day is a daily again
    T_EQ_INT(runs(), 2);
    T_EQ_INT(g_nreq, 2);
    rig_close(&r);
    tls_srv_stop(&s);
}

// The marker alone (a place that cannot be asked) and the directory alone (a marker lost) each tell the day.
static void a_restart_finds_the_day_in_the_marker_or_in_the_directory(void) {
    fresh();
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14, .dir = "" }, true);   // dir "": a bucket, only the marker
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    rig_close(&r);
    rig_open(&r, (cb_backup_opts){ .keep_days = 14, .dir = "" }, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 15, 0, 0, 0)), 1);
    cb_backup_status st;
    cb_backup_get_status(r.b, &st);
    T_EQ_INT(st.dailies, 0);
    rig_close(&r);
    // The marker is lost: the directory place has today's daily.
    char marker[400];
    snprintf(marker, sizeof marker, "%s.backup-daily", g_db);
    T_EQ_INT(unlink(marker), 0);
    rig_open(&r, (cb_backup_opts){ .keep_days = 14 }, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 16, 0, 0, 0)), 1);
    cb_backup_get_status(r.b, &st);
    T_EQ_INT(st.dailies, 0);
    rig_close(&r);
    // A marker that is not a date says nothing: the day gets its daily.
    write_file(marker, "garbage\n", 0600);
    char dp[700];
    snprintf(dp, sizeof dp, "%s/cbase/latest.sqlite.daily/2026-12-01", g_place);
    T_EQ_INT(unlink(dp), 0);
    rig_open(&r, (cb_backup_opts){ .keep_days = 14 }, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 17, 0, 0, 0)), 1);
    cb_backup_get_status(r.b, &st);
    T_EQ_INT(st.dailies, 1);
    rig_close(&r);
}

// ---- the history across a restart -----------------------------------------------------------------

// The log lines since `seq` at `level` and above that hold every one of a and b (b NULL: a alone).
static int said_since(uint64_t seq, int level, const char *a, const char *b) {
    cb_log_entry e[64];
    const size_t n = cb_log_read(seq, level, e, 64);
    int k = 0;
    for (size_t i = 0; i < n; i++)
        if (strstr(e[i].msg, a) && (!b || strstr(e[i].msg, b))) k++;
    return k;
}

static void marker_path(char *out, size_t cap) { snprintf(out, cap, "%s.backup-daily", g_db); }

// A restart reads the last daily and the hook's last run from the marker before its first backup, and the status
// line says them; its counts are its own.
static void a_restart_tells_the_last_daily_and_the_off_site_step(void) {
    fresh();
    hook_script(4, "", "");
    rig r;
    cb_backup_opts o = { .keep_days = 14, .hook = g_hook, .hook_timeout_s = 20 };
    rig_open(&r, o, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);   // the daily, and a hook that exits 4
    rig_close(&r);
    hook_script(0, "", "");
    uint64_t seq = cb_log_last_seq();
    rig_open(&r, o, true);
    cb_backup_status s;
    cb_backup_get_status(r.b, &s);   // configured, no backup yet
    T_EQ_INT(s.last_daily_ms, at(2026, 12, 1, 10, 0, 0, 0));
    T_EQ_INT(s.last_hook_ms, at(2026, 12, 1, 10, 0, 0, 0));
    T_CHECK(!s.last_hook_ok);
    T_EQ_INT(s.last_hook_exit, 4);
    T_EQ_INT(s.dailies, 0);
    rig_close(&r);
    // A hook that succeeded, read back the same way, and the status line that says both.
    fresh();
    hook_script(0, "", "");
    o.hook = g_hook;
    rig_open(&r, o, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    rig_close(&r);
    rig_open(&r, o, true);
    seq = cb_log_last_seq();
    T_EQ_INT(step(&r, at(2026, 12, 1, 15, 0, 0, 0)), 1);
    T_EQ_INT(said_since(seq, CB_LOG_INFO, "last daily 2026-12-01T10:00:00", "last off-site 2026-12-01T10:00:00 ok;"), 1);
    T_EQ_INT(said_since(seq, CB_LOG_INFO, "since start ok=1 failed=0 dailies=0 off-site ok=0 off-site failed=0", NULL), 1);
    cb_backup_get_status(r.b, &s);
    T_CHECK(s.last_hook_ok);
    T_EQ_INT(s.last_hook_exit, 0);
    rig_close(&r);
}

// The last good backup survives a restart: it is in the marker, so a restart reads it before its first backup.
// A marker from before (no ok_ms) loads with 0. The counts stay the process's own.
static void a_restart_keeps_the_last_ok(void) {
    fresh();
    rig r;
    cb_backup_opts o = { .keep_days = 14 };
    rig_open(&r, o, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);   // the daily
    T_EQ_INT(step(&r, at(2026, 12, 1, 15, 0, 0, 0)), 1);   // a backup that is not a daily
    rig_close(&r);
    rig_open(&r, o, true);
    cb_backup_status s;
    cb_backup_get_status(r.b, &s);   // configured, no backup yet
    T_EQ_INT(s.last_ok_ms, at(2026, 12, 1, 15, 0, 0, 0));
    T_EQ_INT(s.last_daily_ms, at(2026, 12, 1, 10, 0, 0, 0));
    T_EQ_INT(s.ok, 0);
    rig_close(&r);
    // a marker of before: the day and the daily only
    char marker[400];
    marker_path(marker, sizeof marker);
    write_file(marker, "2026-12-01\ndaily_ms=1\n", 0600);
    rig_open(&r, o, true);
    cb_backup_get_status(r.b, &s);
    T_EQ_INT(s.last_ok_ms, 0);
    T_EQ_INT(s.last_daily_ms, 1);
    rig_close(&r);
}

// The same with daily copies off: the marker is still written after each backup, and a restart reads last_ok_ms.
static void a_restart_keeps_the_last_ok_with_daily_copies_off(void) {
    fresh();
    rig r;
    cb_backup_opts o = { .keep_days = 0 };
    rig_open(&r, o, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    rig_close(&r);
    rig_open(&r, o, true);
    cb_backup_status s;
    cb_backup_get_status(r.b, &s);
    T_EQ_INT(s.last_ok_ms, at(2026, 12, 1, 10, 0, 0, 0));
    T_EQ_INT(s.last_daily_ms, 0);
    T_EQ_INT(s.ok, 0);
    T_EQ_INT(step(&r, at(2026, 12, 2, 10, 0, 0, 0)), 1);   // the restart backs up again
    rig_close(&r);
}

// A crash after the marker says the day's daily and before the hook finished: the restart owes the hook, and its
// first tick runs it, changed database or not. A marker lost with the day's file in a directory place owes it too.
static void a_crash_before_the_hook_finished_runs_it_after_the_restart(void) {
    fresh();
    char marker[400], seen[400], extra[1000];
    marker_path(marker, sizeof marker);
    snprintf(seen, sizeof seen, "%s/marker.at-hook", g_dir);
    // The hook copies the marker as it is while the hook runs: what a crash at that moment leaves on disk.
    snprintf(extra, sizeof extra, "cat '%s' > '%s'", marker, seen);
    hook_script(0, "", extra);
    rig r;
    cb_backup_opts o = { .keep_days = 14, .hook = g_hook, .hook_timeout_s = 20 };
    rig_open(&r, o, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    T_EQ_INT(runs(), 1);
    rig_close(&r);
    char *crash = slurp(seen);
    T_CHECK(strncmp(crash, "2026-12-01\n", 11) == 0);
    T_CHECK(strstr(crash, "\nhook_owed=2026-12-01\n") != NULL);   // written before the hook ran
    write_file(marker, crash, 0600);   // the crash: the hook's run never finished
    free(crash);
    rig_open(&r, o, true);
    g_now = at(2026, 12, 1, 10, 5, 0, 0);
    T_EQ_INT(cb_backup_once(r.b), 1);   // the first upload of a process, and the owed hook
    T_EQ_INT(runs(), 2);
    char want[700];
    snprintf(want, sizeof want, "%s/cbase/latest.sqlite.daily/2026-12-01", g_place);
    char *a = slurp(g_arg);
    T_EQ_STR(a, want);   // the owed day's daily
    free(a);
    char *m = slurp(marker);
    T_CHECK(strstr(m, "hook_owed") == NULL);   // paid
    T_CHECK(strstr(m, "\nhook_ok=1\n") != NULL);
    free(m);
    T_CHECK(!daily_exists("2026-12-02"));
    g_now = at(2026, 12, 1, 11, 0, 0, 0);
    T_EQ_INT(cb_backup_once(r.b), 0);   // nothing changed, nothing owed
    T_EQ_INT(runs(), 2);
    rig_close(&r);
    // The marker lost after the day's daily went up: the directory place has the file, and the hook may not have
    // run, so it runs again (a hook replaces the day's copy: twice is the same copy, never none).
    T_EQ_INT(unlink(marker), 0);
    rig_open(&r, o, true);
    g_now = at(2026, 12, 1, 12, 0, 0, 0);
    T_EQ_INT(cb_backup_once(r.b), 1);
    T_EQ_INT(runs(), 3);
    cb_backup_status s;
    cb_backup_get_status(r.b, &s);
    T_EQ_INT(s.dailies, 0);   // no second daily
    rig_close(&r);
}

// A failed hook is tried again on later ticks, each wait twice the last, and gives up for that day after HOOK_TRIES
// failed runs, said once; a try that succeeds clears what is owed and tells the check-in it recovered.
static void a_failed_hook_is_retried_until_it_succeeds_or_gives_up(void) {
    fresh();
    char code[400], extra[600];
    snprintf(code, sizeof code, "%s/hook.code", g_dir);
    write_file(code, "1\n", 0600);
    snprintf(extra, sizeof extra, "exit \"$(cat '%s')\"", code);
    hook_script(0, "", extra);
    rig r;
    cb_backup_opts o = { .keep_days = 14, .hook = g_hook, .hook_timeout_s = 20 };
    rig_open(&r, o, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    T_EQ_INT(runs(), 1);
    // The first wait is 5 minutes, then 10, then 20.
    g_now = at(2026, 12, 1, 10, 4, 59, 0);
    T_EQ_INT(cb_backup_once(r.b), 0);
    T_EQ_INT(runs(), 1);
    g_now = at(2026, 12, 1, 10, 5, 0, 0);
    T_EQ_INT(cb_backup_once(r.b), 0);
    T_EQ_INT(runs(), 2);
    g_now = at(2026, 12, 1, 10, 14, 59, 0);
    T_EQ_INT(cb_backup_once(r.b), 0);
    T_EQ_INT(runs(), 2);
    g_now = at(2026, 12, 1, 10, 15, 0, 0);
    T_EQ_INT(cb_backup_once(r.b), 0);
    T_EQ_INT(runs(), 3);
    // The tries survive a restart, and a restart tries at once.
    rig_close(&r);
    char marker[400];
    marker_path(marker, sizeof marker);
    char *m = slurp(marker);
    T_CHECK(strstr(m, "\nhook_owed=2026-12-01\n") != NULL);
    T_CHECK(strstr(m, "\nhook_tries=3\n") != NULL);
    free(m);
    rig_open(&r, o, true);
    write_file(code, "0\n", 0600);
    g_now = at(2026, 12, 1, 10, 16, 0, 0);
    T_EQ_INT(cb_backup_once(r.b), 1);
    T_EQ_INT(runs(), 4);
    cb_backup_status s;
    cb_backup_get_status(r.b, &s);
    T_CHECK(s.last_hook_ok);
    T_EQ_INT(s.last_hook_ms, at(2026, 12, 1, 10, 16, 0, 0));
    T_EQ_INT(s.offsite_ok, 1);
    m = slurp(marker);
    T_CHECK(strstr(m, "hook_owed") == NULL);
    free(m);
    g_now = at(2026, 12, 1, 12, 0, 0, 0);
    T_EQ_INT(cb_backup_once(r.b), 0);
    T_EQ_INT(runs(), 4);   // paid: no more runs
    // A day whose hook never succeeds: HOOK_TRIES runs in all, a restart in the middle included, then one WARN, then
    // none.
    write_file(code, "1\n", 0600);
    const uint64_t seq = cb_log_last_seq();
    T_EQ_INT(step(&r, at(2026, 12, 2, 10, 0, 0, 0)), 1);
    for (int h = 1; h <= 20; h++) {
        g_now = at(2026, 12, 2, 10, 0, 0, 0) + (int64_t)h * 3 * 3600 * 1000 / 2;   // every 90 minutes
        if (g_now >= at(2026, 12, 3, 0, 0, 0, 0)) break;
        if (runs() == 4 + 3) {   // three failed runs: the restart keeps the count
            rig_close(&r);
            rig_open(&r, o, true);
        }
        (void)cb_backup_once(r.b);
    }
    T_EQ_INT(runs(), 4 + 6);
    T_EQ_INT(said_since(seq, CB_LOG_WARN, "2026-12-02", "gave up"), 1);
    m = slurp(marker);
    T_CHECK(strstr(m, "hook_owed") == NULL);
    free(m);
    T_EQ_INT(step(&r, at(2026, 12, 3, 10, 0, 0, 0)), 1);   // the next day's daily runs it again
    T_EQ_INT(runs(), 11);
    // A day still owed when the next daily comes: its try runs first, then the newer daily replaces it, said once.
    const uint64_t seq2 = cb_log_last_seq();
    T_EQ_INT(step(&r, at(2026, 12, 4, 10, 0, 0, 0)), 1);
    T_EQ_INT(runs(), 13);
    T_EQ_INT(said_since(seq2, CB_LOG_WARN, "2026-12-03", "never sent"), 1);
    m = slurp(marker);
    T_CHECK(strstr(m, "\nhook_owed=2026-12-04\nhook_tries=1\n") != NULL);
    free(m);
    rig_close(&r);
}

// A process killed during the hook's run, again and again (a crash loop): each run that started is counted, so the
// restarts meet the same cap as failed runs, and the day is given up with one WARN rather than run forever.
static void a_crash_loop_during_the_hook_meets_the_cap(void) {
    fresh();
    char marker[400], seen[400], extra[1000];
    marker_path(marker, sizeof marker);
    snprintf(seen, sizeof seen, "%s/marker.at-hook", g_dir);
    // The hook copies the marker as it is during the run: what the kill leaves on disk.
    snprintf(extra, sizeof extra, "cat '%s' > '%s'", marker, seen);
    hook_script(0, "", extra);
    rig r;
    cb_backup_opts o = { .keep_days = 14, .hook = g_hook, .hook_timeout_s = 20 };
    rig_open(&r, o, true);
    const uint64_t seq = cb_log_last_seq();
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    T_EQ_INT(runs(), 1);
    for (int k = 1; k <= 10; k++) {
        const int before = runs();
        char *crash = slurp(seen);   // the kill during the last run: the marker as it was while the hook ran
        write_file(marker, crash, 0600);
        free(crash);
        rig_close(&r);
        rig_open(&r, o, true);
        g_now = at(2026, 12, 1, 10, k, 0, 0);
        (void)cb_backup_once(r.b);
        if (runs() == before) break;   // given up: no run, nothing left to kill
    }
    T_EQ_INT(runs(), 6);   // HOOK_TRIES runs in all, the first daily's included
    T_EQ_INT(said_since(seq, CB_LOG_WARN, "2026-12-01", "gave up"), 1);
    char *m = slurp(marker);
    T_CHECK(strstr(m, "hook_owed") == NULL);
    free(m);
    rig_close(&r);
}

// A marker of before (the day alone) still keeps a restart from a second daily, and the status says the day.
static void a_one_line_marker_of_before_still_parses(void) {
    fresh();
    char marker[400];
    marker_path(marker, sizeof marker);
    write_file(marker, "2026-12-01\n", 0600);
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14, .dir = "" }, true);   // a bucket: the marker alone tells the day
    const uint64_t seq = cb_log_last_seq();
    T_EQ_INT(step(&r, at(2026, 12, 1, 15, 0, 0, 0)), 1);
    cb_backup_status s;
    cb_backup_get_status(r.b, &s);
    T_EQ_INT(s.dailies, 0);
    T_EQ_INT(s.last_daily_ms, 0);   // the marker had no time
    T_EQ_INT(said_since(seq, CB_LOG_INFO, "last daily 2026-12-01,", "last off-site never;"), 1);
    T_EQ_INT(step(&r, at(2026, 12, 2, 9, 0, 0, 0)), 1);
    cb_backup_get_status(r.b, &s);
    T_EQ_INT(s.dailies, 1);
    char *m = slurp(marker);
    T_CHECK(strncmp(m, "2026-12-02\n", 11) == 0);
    T_CHECK(strstr(m, "\ndaily_ms=") != NULL);
    free(m);
    rig_close(&r);
}

// ---- restore, status -------------------------------------------------------------------------

static void a_restore_at_start_reads_the_directory(void) {
    fresh();
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14 }, true);
    for (int i = 0; i < 3; i++) T_EQ_INT(step(&r, at(2026, 12, 1 + i, 10, 0, 0, 0)), 1);
    rig_close(&r);
    char fresh_db[400];
    snprintf(fresh_db, sizeof fresh_db, "%s/db/restored.sqlite", g_dir);
    cb_blob b;
    T_EQ_INT(cb_blob_dir_open(g_place, g_db, &b), CB_OK);
    T_EQ_INT(cb_backup_restore(&b, "cbase/latest.sqlite", fresh_db), CB_OK);
    T_EQ_INT(count_rows(fresh_db, "SELECT count(*) FROM signin_fails WHERE email LIKE 'p%'"), 3);
    // With no backup stored, a start is empty and logged.
    snprintf(fresh_db, sizeof fresh_db, "%s/db/other.sqlite", g_dir);
    T_EQ_INT(cb_backup_restore(&b, "cbase/never.sqlite", fresh_db), CB_OK);
    T_CHECK(!exists("%s%s", fresh_db, ""));
    if (b.close) b.close(b.ud);
}

static void the_status_and_the_log_line_carry_the_times_and_counts(void) {
    fresh();
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14 }, true);
    cb_backup_status s;
    cb_backup_get_status(r.b, &s);
    T_EQ_INT(s.last_ok_ms, 0);
    T_EQ_INT(s.last_daily_ms, 0);
    T_EQ_INT(s.last_fail_ms, 0);
    const int64_t t1 = at(2026, 12, 1, 10, 0, 0, 0), t2 = at(2026, 12, 1, 12, 0, 0, 0), t3 = at(2026, 12, 1, 13, 0, 0, 0);
    uint64_t seq = cb_log_last_seq();
    T_EQ_INT(step(&r, t1), 1);
    cb_log_entry e[64];
    size_t n = cb_log_read(seq, CB_LOG_INFO, e, 64), lines = 0;
    for (size_t i = 0; i < n; i++)
        if (strstr(e[i].msg, "backup status:")) {
            lines++;
            T_CHECK(strstr(e[i].msg, "last ok 2026-12-01T10:00:00") != NULL);
            T_CHECK(strstr(e[i].msg, "last daily 2026-12-01T10:00:00") != NULL);
            T_CHECK(strstr(e[i].msg, "last failure never") != NULL);
            T_CHECK(strstr(e[i].msg, "ok=1 failed=0 dailies=1") != NULL);
        }
    T_EQ_INT(lines, 1);   // one line per backup
    g_fail_put = 1;
    seq = cb_log_last_seq();
    T_CHECK(step(&r, t2) < 0);
    g_fail_put = 0;
    n = cb_log_read(seq, CB_LOG_INFO, e, 64);
    lines = 0;
    for (size_t i = 0; i < n; i++)
        if (strstr(e[i].msg, "backup status:")) {
            lines++;
            T_CHECK(strstr(e[i].msg, "last ok 2026-12-01T10:00:00") != NULL);
            T_CHECK(strstr(e[i].msg, "ok=1 failed=1 dailies=1") != NULL);
            T_CHECK(strstr(e[i].msg, "last failure 2026-12-01T12:00:00: backup: ") != NULL);
        }
    T_EQ_INT(lines, 1);   // a failed backup says it too
    cb_backup_get_status(r.b, &s);
    T_EQ_INT(s.last_ok_ms, t1);
    T_EQ_INT(s.last_daily_ms, t1);
    T_EQ_INT(s.last_fail_ms, t2);
    T_CHECK(strstr(s.last_fail_reason, "CB_E_IO") != NULL || strstr(s.last_fail_reason, "I/O") != NULL || s.last_fail_reason[0]);
    T_EQ_INT(s.ok, 1);
    T_EQ_INT(s.failed, 1);
    T_EQ_INT(step(&r, t3), 1);
    cb_backup_get_status(r.b, &s);
    T_EQ_INT(s.last_ok_ms, t3);
    T_EQ_INT(s.last_daily_ms, t1);   // a second backup the same day is not a daily
    T_EQ_INT(s.last_fail_ms, t2);    // the last failure stays
    T_EQ_INT(s.ok, 2);
    T_EQ_INT(s.failed, 1);
    T_EQ_INT(s.dailies, 1);
    rig_close(&r);
}

// ---- the settings ---------------------------------------------------------------------------

static const char *const SETTINGS[] = { "CBASE_BACKUP_BUCKET", "CBASE_BACKUP_DIR", "CBASE_BACKUP_KEEP_DAYS", "CBASE_BACKUP_HOOK",
                                        "CBASE_BACKUP_HOOK_TIMEOUT_S", "CBASE_BACKUP_PING_URL", "CBASE_BACKUP_KEY",
                                        "CBASE_BACKUP_INTERVAL_S" };

static void clear_settings(void) {
    for (size_t i = 0; i < sizeof SETTINGS / sizeof SETTINGS[0]; i++) unsetenv(SETTINGS[i]);
}

static int prepare(const char *db) {
    cb_config cfg;
    memset(&cfg, 0, sizeof cfg);
    snprintf(cfg.db_path, sizeof cfg.db_path, "%s", db);
    return cb_backup_serve_prepare(&cfg);
}

static void the_settings_are_refused_when_they_do_not_hold(void) {
    fresh();
    clear_settings();
    T_EQ_INT(prepare(g_db), CB_OK);   // no place: nothing to do
    setenv("CBASE_BACKUP_DIR", g_place, 1);
    T_EQ_INT(prepare(g_db), CB_OK);   // a directory with nothing stored: an empty start
    setenv("CBASE_BACKUP_BUCKET", "some-bucket", 1);
    T_EQ_INT(prepare(g_db), CB_E_INVALID);   // both places
    unsetenv("CBASE_BACKUP_BUCKET");
    static const char *const BAD_DAYS[] = { "0", "3651", "-1", "x", "1.5", "99999999999999999999" };
    for (size_t i = 0; i < sizeof BAD_DAYS / sizeof BAD_DAYS[0]; i++) {
        setenv("CBASE_BACKUP_KEEP_DAYS", BAD_DAYS[i], 1);
        T_EQ_INT(prepare(g_db), CB_E_INVALID);
    }
    setenv("CBASE_BACKUP_KEEP_DAYS", "1", 1);
    T_EQ_INT(prepare(g_db), CB_OK);
    setenv("CBASE_BACKUP_KEEP_DAYS", "3650", 1);
    T_EQ_INT(prepare(g_db), CB_OK);
    unsetenv("CBASE_BACKUP_KEEP_DAYS");
    setenv("CBASE_BACKUP_HOOK_TIMEOUT_S", "0", 1);
    T_EQ_INT(prepare(g_db), CB_E_INVALID);
    setenv("CBASE_BACKUP_HOOK_TIMEOUT_S", "86401", 1);
    T_EQ_INT(prepare(g_db), CB_E_INVALID);
    unsetenv("CBASE_BACKUP_HOOK_TIMEOUT_S");
    setenv("CBASE_BACKUP_HOOK", "relative/hook.sh", 1);
    T_EQ_INT(prepare(g_db), CB_E_INVALID);   // not an absolute path
    hook_script(0, "", "");
    char cwd[512];
    T_CHECK(getcwd(cwd, sizeof cwd) != NULL);
    T_EQ_INT(chdir(g_dir), 0);
    setenv("CBASE_BACKUP_HOOK", "hook.sh", 1);   // a real executable, named relative to the working directory
    T_EQ_INT(prepare(g_db), CB_E_INVALID);
    T_EQ_INT(chdir(cwd), 0);
    setenv("CBASE_BACKUP_HOOK", g_dir, 1);
    T_EQ_INT(prepare(g_db), CB_E_INVALID);   // a directory
    hook_script(0, "", "");
    T_EQ_INT(chmod(g_hook, 0600), 0);
    setenv("CBASE_BACKUP_HOOK", g_hook, 1);
    T_EQ_INT(prepare(g_db), CB_E_INVALID);   // not executable
    T_EQ_INT(chmod(g_hook, 0700), 0);
    T_EQ_INT(prepare(g_db), CB_OK);
    unsetenv("CBASE_BACKUP_HOOK");
    static const char *const BAD_URL[] = { "http://hc.example/x", "hc.example/x", "https://", "https://:443/x", "https://u@hc.example/x",
                                           "https://hc.example:0/x", "https://hc.example:99999/x", "https://hc.example:80a/x",
                                           // The URL goes into a request line: a blank, a control byte or a fragment splits or hides it.
                                           "https://hc.example/a b", "https://hc.exa mple/x", "https://hc.example/x ",
                                           "https://hc.example/x\r\nHost: evil", "https://hc.example/x\n", "https://hc.example/x\r",
                                           "https://hc.example/\t", "https://hc.example/x\x01y", "https://hc.example/x\x1f",
                                           "https://hc.example/x\x7f", "https://hc.example/x#frag", "https://hc.example/x?a=1#f",
                                           "https://hc.example#x", "https://hc.example:443 /x", "https://hc.example/x?a=b c" };
    for (size_t i = 0; i < sizeof BAD_URL / sizeof BAD_URL[0]; i++) {
        setenv("CBASE_BACKUP_PING_URL", BAD_URL[i], 1);
        T_EQ_INT(prepare(g_db), CB_E_INVALID);
    }
    setenv("CBASE_BACKUP_PING_URL", "https://hc-ping.example:8443/uuid?x=1", 1);
    T_EQ_INT(prepare(g_db), CB_OK);
    unsetenv("CBASE_BACKUP_PING_URL");
    // The directory is checked at start: one that is not safe stops it.
    T_EQ_INT(chmod(g_place, 0777), 0);
    T_EQ_INT(prepare(g_db), CB_E_INVALID);
    T_EQ_INT(chmod(g_place, 0700), 0);
    clear_settings();
}

static void the_interval_and_the_key_are_refused_when_they_do_not_hold(void) {
    fresh();
    clear_settings();
    setenv("CBASE_BACKUP_DIR", g_place, 1);
    static const char *const BAD_INTERVAL[] = { "0", "86401", "-1", "x", "1.5", "99999999999999999999" };
    for (size_t i = 0; i < sizeof BAD_INTERVAL / sizeof BAD_INTERVAL[0]; i++) {
        setenv("CBASE_BACKUP_INTERVAL_S", BAD_INTERVAL[i], 1);
        T_EQ_INT(prepare(g_db), CB_E_INVALID);
    }
    setenv("CBASE_BACKUP_INTERVAL_S", "1", 1);
    T_EQ_INT(prepare(g_db), CB_OK);
    setenv("CBASE_BACKUP_INTERVAL_S", "86400", 1);
    T_EQ_INT(prepare(g_db), CB_OK);
    unsetenv("CBASE_BACKUP_INTERVAL_S");
    // A key is relative and every segment of it names something.
    static const char *const BAD_KEY[] = { "../x", "/abs/key", "a//b", "a/./b", "x/", "a/../../b", "." };
    for (size_t i = 0; i < sizeof BAD_KEY / sizeof BAD_KEY[0]; i++) {
        setenv("CBASE_BACKUP_KEY", BAD_KEY[i], 1);
        T_EQ_INT(prepare(g_db), CB_E_INVALID);
    }
    char longkey[300];
    memset(longkey, 'k', sizeof longkey - 1);
    longkey[sizeof longkey - 1] = 0;
    setenv("CBASE_BACKUP_KEY", longkey, 1);
    T_EQ_INT(prepare(g_db), CB_E_INVALID);
    longkey[256] = 0;   // the key's buffer holds 255 characters
    setenv("CBASE_BACKUP_KEY", longkey, 1);
    T_EQ_INT(prepare(g_db), CB_E_INVALID);
    setenv("CBASE_BACKUP_KEY", "sub/ok.sqlite", 1);
    T_EQ_INT(prepare(g_db), CB_OK);
    // The same checks for a bucket place, before anything is opened.
    unsetenv("CBASE_BACKUP_DIR");
    setenv("CBASE_BACKUP_BUCKET", "some-bucket", 1);
    setenv("CBASE_BACKUP_KEY", "../x", 1);
    T_EQ_INT(prepare(g_db), CB_E_INVALID);
    unsetenv("CBASE_BACKUP_BUCKET");
    // A key that is the database file itself: a backup would be written over it.
    char inner[600], dbp[700], symlnk[600];
    snprintf(inner, sizeof inner, "%s/inner", g_place);
    T_EQ_INT(mkdir(inner, 0700), 0);
    snprintf(dbp, sizeof dbp, "%s/inner/live.sqlite", g_place);
    setenv("CBASE_BACKUP_DIR", g_place, 1);
    setenv("CBASE_BACKUP_KEY", "inner/live.sqlite", 1);
    T_EQ_INT(prepare(dbp), CB_E_INVALID);   // the file does not exist yet: the paths are compared
    char dbsym[700];
    snprintf(symlnk, sizeof symlnk, "%s/link", g_dir);
    T_EQ_INT(symlink(inner, symlnk), 0);
    snprintf(dbsym, sizeof dbsym, "%s/link/live.sqlite", g_dir);
    T_EQ_INT(prepare(dbsym), CB_E_INVALID);   // not there yet, named through a symlink to the same directory
    char elsewhere[700];
    snprintf(elsewhere, sizeof elsewhere, "%s/db/live.sqlite", g_dir);
    T_EQ_INT(prepare(elsewhere), CB_OK);   // the same name in another directory is another file
    write_file(dbp, "x", 0600);
    T_EQ_INT(prepare(dbp), CB_E_INVALID);   // it does
    T_EQ_INT(prepare(dbsym), CB_E_INVALID);
    setenv("CBASE_BACKUP_KEY", "inner/other.sqlite", 1);
    T_EQ_INT(prepare(dbsym), CB_OK);   // another file of the same directory is fine
    setenv("CBASE_BACKUP_KEY", "inner/live.sqlite", 1);
    char dbcopy[700];
    snprintf(dbcopy, sizeof dbcopy, "%s/db/linked.sqlite", g_dir);
    snprintf(dbp, sizeof dbp, "%s/inner/live.sqlite", g_place);
    T_EQ_INT(link(dbp, dbcopy), 0);
    T_EQ_INT(prepare(dbcopy), CB_E_INVALID);   // a hard link to it is the same file
    clear_settings();
}

static void a_start_restores_from_the_directory_and_stops_when_it_cannot(void) {
    fresh();
    clear_settings();
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14 }, true);
    T_EQ_INT(step(&r, at(2026, 12, 1, 10, 0, 0, 0)), 1);
    rig_close(&r);
    T_EQ_INT(unlink(g_db), 0);   // the machine lost its database
    setenv("CBASE_BACKUP_DIR", g_place, 1);
    T_EQ_INT(prepare(g_db), CB_OK);
    T_EQ_INT(count_rows(g_db, "SELECT count(*) FROM signin_fails WHERE email = 'p0'"), 1);
    T_EQ_INT(prepare(g_db), CB_OK);   // a database that is there is left alone
    // A stored copy that does not open is not started over.
    T_EQ_INT(unlink(g_db), 0);
    char bad[700];
    snprintf(bad, sizeof bad, "%s/cbase/latest.sqlite", g_place);
    write_file(bad, "this is not a database, it is a long enough string to look like a header and then some", 0600);
    T_EQ_INT(prepare(g_db), CB_E_DB);
    T_CHECK(!exists("%s%s", g_db, ""));
    // The key names the object: another key is another (empty) start.
    setenv("CBASE_BACKUP_KEY", "other/key.sqlite", 1);
    T_EQ_INT(prepare(g_db), CB_OK);
    T_CHECK(!exists("%s%s", g_db, ""));
    clear_settings();
}

static void a_failure_does_not_use_up_the_day(void) {
    fresh();
    rig r;
    rig_open(&r, (cb_backup_opts){ .keep_days = 14 }, true);
    g_fail_put = 2;   // the latest goes up, the daily's own put fails
    T_CHECK(step(&r, at(2026, 12, 1, 1, 0, 0, 0)) < 0);
    T_CHECK(!daily_exists("2026-12-01"));
    g_fail_put = 0;
    T_EQ_INT(step(&r, at(2026, 12, 1, 2, 0, 0, 0)), 1);   // the same day, once it works
    T_CHECK(daily_exists("2026-12-01"));
    rig_close(&r);
}

static void serve_starts_with_the_defaults_and_says_so(void) {
    fresh();
    clear_settings();
    setenv("CBASE_BACKUP_DIR", g_place, 1);
    hook_script(0, "", "");
    setenv("CBASE_BACKUP_HOOK", g_hook, 1);
    cb_store *st = NULL;
    T_EQ_INT(t_open_sqlite(g_db, &st), CB_OK);
    cb_config cfg;
    memset(&cfg, 0, sizeof cfg);
    snprintf(cfg.db_path, sizeof cfg.db_path, "%s", g_db);
    cb_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.cfg = &cfg;
    ctx.store = st;
    uint64_t seq = cb_log_last_seq();
    cb_backup_serve_start(&ctx);
    cb_log_entry e[64];
    size_t n = cb_log_read(seq, CB_LOG_INFO, e, 64);
    bool defaults = false;
    for (size_t i = 0; i < n; i++)
        if (strstr(e[i].msg, "every 60 s") && strstr(e[i].msg, "14 daily copies kept") && strstr(e[i].msg, "timeout 600 s")) defaults = true;
    T_CHECK(defaults);
    setenv("CBASE_BACKUP_KEEP_DAYS", "5", 1);
    setenv("CBASE_BACKUP_HOOK_TIMEOUT_S", "7", 1);
    seq = cb_log_last_seq();
    cb_backup_serve_start(&ctx);
    n = cb_log_read(seq, CB_LOG_INFO, e, 64);
    bool set = false;
    for (size_t i = 0; i < n; i++)
        if (strstr(e[i].msg, "5 daily copies kept") && strstr(e[i].msg, "timeout 7 s")) set = true;
    T_CHECK(set);
    // A hook with no place is said, and nothing starts.
    unsetenv("CBASE_BACKUP_DIR");
    seq = cb_log_last_seq();
    cb_backup_serve_start(&ctx);
    n = cb_log_read(seq, CB_LOG_WARN, e, 64);
    bool said = false;
    for (size_t i = 0; i < n; i++) if (strstr(e[i].msg, "without a backup place")) said = true;
    T_CHECK(said);
    cb_store_close(st);
    clear_settings();
}

// ---- the app's read (cbase/backup.h) ------------------------------------------------------

// The app reads what the backup serve started last did, through the provider: the time it last finished,
// the last failure and the off-site hook's last run, the same numbers as the backup's own status.
static void an_app_reads_the_status_of_the_backup_serve_runs(void) {
    fresh();
    clear_settings();
    cb_backup_status s;
    memset(&s, 0x5a, sizeof s);
    T_EQ_INT(cb_backup_read_status(&(cb_ctx){ 0 }, &s), CB_OK);   // no provider: no backup, every field 0
    T_CHECK(!s.running);
    T_EQ_INT(s.last_ok_ms, 0);
    T_EQ_STR(s.last_fail_reason, "");
    cb_provider none = cb_provider_local;   // a provider that runs no backup (the Lambda's)
    none.backup_status = NULL;
    memset(&s, 0x5a, sizeof s);
    T_EQ_INT(cb_backup_read_status(&(cb_ctx){ .prov = &none }, &s), CB_OK);
    T_CHECK(!s.running);
    T_EQ_INT(s.last_hook_ms, 0);

    setenv("CBASE_BACKUP_DIR", g_place, 1);
    hook_script(3, "the far side is full", "");
    setenv("CBASE_BACKUP_HOOK", g_hook, 1);
    cb_store *st = NULL;
    T_EQ_INT(t_open_sqlite(g_db, &st), CB_OK);
    cb_config cfg;
    memset(&cfg, 0, sizeof cfg);
    snprintf(cfg.db_path, sizeof cfg.db_path, "%s", g_db);
    spawner_up();
    cb_ctx ctx = { .cfg = &cfg, .store = st, .spawner = g_sp };   // no loop: the test runs the backup itself
    cb_backup_serve_start(&ctx);
    cb_backup *b = cb_backup_serving();
    T_CHECK(b != NULL);
    const cb_ctx app = { .prov = &cb_provider_local };   // what a handler's ctx carries
    T_EQ_INT(cb_backup_read_status(&app, &s), CB_OK);
    T_CHECK(s.running);   // started, nothing done yet
    T_EQ_INT(s.last_ok_ms, 0);
    T_EQ_INT(s.last_hook_ms, 0);

    put_item(st, "p0");
    const int64_t t0 = cb_now_ms();
    T_EQ_INT(cb_backup_once(b), 1);   // the first backup is the day's daily, and the hook runs after it
    const int64_t t1 = cb_now_ms();
    T_EQ_INT(cb_backup_read_status(&app, &s), CB_OK);
    T_CHECK(s.running);
    T_CHECK(s.last_ok_ms >= t0 && s.last_ok_ms <= t1);
    T_CHECK(s.last_daily_ms >= t0 && s.last_daily_ms <= t1);
    T_CHECK(s.last_hook_ms >= t0 && s.last_hook_ms <= t1);
    T_CHECK(!s.last_hook_ok);
    T_EQ_INT(s.last_hook_exit, 3);
    T_CHECK(s.last_fail_ms >= t0 && s.last_fail_ms <= t1);
    T_CHECK(strstr(s.last_fail_reason, "off-site hook failed") != NULL);
    T_EQ_INT(s.ok, 1);
    T_EQ_INT(s.offsite_failed, 1);
    cb_backup_status own;
    cb_backup_get_status(b, &own);
    T_CHECK(memcmp(&s, &own, sizeof s) == 0);   // the app's read is the backup's own status, field for field

    cb_store_close(st);
    clear_settings();
}

int main(void) {
    cb_log_init(CB_LOG_INFO, 0);
    T_RUN(the_directory_blob_round_trips);
    T_RUN(a_key_cannot_leave_the_directory);
    T_RUN(a_crash_before_the_rename_leaves_the_old_object);
    T_RUN(a_directory_that_is_not_safe_is_refused);
    T_RUN(three_days_keep_one_daily_each);
    T_RUN(a_quiet_day_still_keeps_its_daily);
    T_RUN(the_oldest_daily_is_deleted_past_keep_days);
    T_RUN(a_place_without_del_keeps_them_and_says_so_once);
    T_RUN(a_day_of_failures_keeps_no_daily);
    T_RUN(the_day_is_the_utc_day);
    T_RUN(a_clock_going_back_does_not_overwrite_a_daily);
    T_RUN(a_clock_jump_forward_does_not_wipe_the_dailies);
    T_RUN(the_sweep_skips_a_gap_of_more_than_two_days_only);
    T_RUN(no_keep_days_keeps_no_dailies);
    T_RUN(the_hook_runs_after_each_daily_with_its_path);
    T_RUN(a_bucket_place_hands_the_hook_the_key);
    T_RUN(a_failing_hook_is_a_failed_off_site_step_not_a_failed_backup);
    T_RUN(a_descriptor_open_in_the_server_is_not_in_the_hook);
    T_RUN(a_hook_that_runs_too_long_is_killed);
    T_RUN(the_hook_gets_no_secrets_and_no_shell);
    T_RUN(the_withheld_names);
    T_RUN(a_hook_that_does_not_start_is_a_failed_step);
    T_RUN(a_check_in_follows_success_and_failure);
    T_RUN(a_failing_hook_pings_fail_and_not_success);
    T_RUN(a_check_in_that_cannot_connect_does_not_fail_the_backup);
    T_RUN(a_restart_in_the_middle_of_a_day_keeps_one_daily);
    T_RUN(a_restart_finds_the_day_in_the_marker_or_in_the_directory);
    T_RUN(a_restart_tells_the_last_daily_and_the_off_site_step);
    T_RUN(a_restart_keeps_the_last_ok);
    T_RUN(a_restart_keeps_the_last_ok_with_daily_copies_off);
    T_RUN(a_crash_before_the_hook_finished_runs_it_after_the_restart);
    T_RUN(a_failed_hook_is_retried_until_it_succeeds_or_gives_up);
    T_RUN(a_crash_loop_during_the_hook_meets_the_cap);
    T_RUN(a_one_line_marker_of_before_still_parses);
    T_RUN(a_restore_at_start_reads_the_directory);
    T_RUN(the_status_and_the_log_line_carry_the_times_and_counts);
    T_RUN(a_failure_does_not_use_up_the_day);
    T_RUN(serve_starts_with_the_defaults_and_says_so);
    T_RUN(the_settings_are_refused_when_they_do_not_hold);
    T_RUN(the_interval_and_the_key_are_refused_when_they_do_not_hold);
    T_RUN(a_start_restores_from_the_directory_and_stops_when_it_cannot);
    T_RUN(an_app_reads_the_status_of_the_backup_serve_runs);
    spawner_down();
    return T_DONE();
}
