// backup.c - see backup.h.
#include "store/backup.h"

#include "store/backup_hook.h"
#include "store/blob_dir.h"
#include "store/store.h"
#include "net/https.h"
#include "util/clock.h"
#include "util/err.h"
#include "util/log.h"
#include "util/pool.h"
#include "net/loop.h"
#include "num_parse.h"

#include <fcntl.h>
#include <limits.h>
#include <sqlite3.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MOD "backup"

struct cb_backup {
    cb_ctx  *ctx;
    cb_blob  blob;
    char     key[256];
    char     tmp[1100];
    int64_t  interval_ms;
    atomic_bool running;
    unsigned long synced;   // the store's change count at the last upload
    bool     db_up;         // a copy went up since this process started
    uint64_t db_mark;       // the write-behind layer's mark when it was taken
    bool     listed;        // the manifest's files below are what the bucket holds
    cb_store_file *up;      // the layer's files the last manifest named, at the sizes uploaded
    int      n_up;
    atomic_long ok, failed;
    // Dailies, the hook, the check-in (cb_backup_configure) and what they did.
    int      keep_days;
    char     dir[600];      // the directory place's root, "" for a bucket
    char     hook[600];
    int      hook_timeout_s;
    bool     ping_on;
    char     ping_host[256], ping_path[300], ping_query[200];
    int      ping_port;
    int64_t (*now_ms)(void *ud);
    void    *now_ud;
    int64_t  daily_day;     // the UTC day of the last daily kept, or found at the first backup (INT64_MIN: none)
    bool     seeded;        // daily_day has been read from the marker and the place
    bool     behind_said;   // "the clock is behind the last daily" has been logged for this stretch
    char     marker[1110];  // "<db>.backup-daily": the last daily's day as text, beside the database
    bool     owe_ok;        // a failure was told to the check-in: the next success says it recovered
    int64_t  hook_fail_day; // the UTC day whose off-site step failed (INT64_MIN: none)
    long     fail_streak;   // backups failed in a row
    bool     del_said;      // "this place cannot delete" has been logged
    pthread_mutex_t mu;     // guards st (the job thread writes, the console reads)
    cb_backup_status st;
};

// ---- the manifest ----------------------------------------------------------------------
//
// <key>.manifest names the files a restore puts beside the copy under <key>; it is written
// after them, so the files it names are in the bucket. "CBMF", u32 LE format (1), u32 LE
// count, then per file: u8 suffix length, the suffix, u64 LE size (as uploaded).

#define MF_MAGIC "CBMF"
#define MF_MAX 4096

static void mf_key(const cb_backup *b, char *out, size_t cap) { snprintf(out, cap, "%s.manifest", b->key); }

static int mf_write(const char *path, const cb_store_file *f, int n) {
    FILE *o = fopen(path, "wb");
    if (!o) return CB_E_IO;
    uint8_t h[12] = { 'C', 'B', 'M', 'F', 1, 0, 0, 0 };
    for (int i = 0; i < 4; i++) h[8 + i] = (uint8_t)((uint32_t)n >> (8 * i));
    bool ok = fwrite(h, 1, sizeof h, o) == sizeof h;
    for (int i = 0; ok && i < n; i++) {
        uint8_t e[1 + sizeof f[i].suffix + 8];
        const size_t sl = strlen(f[i].suffix);
        e[0] = (uint8_t)sl;
        memcpy(e + 1, f[i].suffix, sl);
        for (int k = 0; k < 8; k++) e[1 + sl + k] = (uint8_t)((uint64_t)f[i].size >> (8 * k));
        ok = fwrite(e, 1, 1 + sl + 8, o) == 1 + sl + 8;
    }
    if (fclose(o) != 0) ok = false;
    return ok ? CB_OK : CB_E_IO;
}

// The files a manifest names (malloc'd), or CB_E_DB for one that does not parse.
static int mf_read(const char *path, cb_store_file **out, int *n) {
    *out = NULL;
    *n = 0;
    FILE *in = fopen(path, "rb");
    if (!in) return CB_E_IO;
    uint8_t h[12];
    int rc = fread(h, 1, sizeof h, in) == sizeof h && memcmp(h, MF_MAGIC, 4) == 0 && h[4] == 1 && !h[5] && !h[6] && !h[7]
                 ? CB_OK : CB_E_DB;
    const uint32_t cnt = (uint32_t)h[8] | (uint32_t)h[9] << 8 | (uint32_t)h[10] << 16 | (uint32_t)h[11] << 24;
    if (rc == CB_OK && cnt > MF_MAX) rc = CB_E_DB;
    cb_store_file *f = rc == CB_OK ? calloc(cnt ? cnt : 1, sizeof *f) : NULL;
    if (rc == CB_OK && !f) rc = CB_E_NOMEM;
    for (uint32_t i = 0; rc == CB_OK && i < cnt; i++) {
        int sl = fgetc(in);
        uint8_t sz[8];
        if (sl <= 0 || sl >= (int)sizeof f[i].suffix || fread(f[i].suffix, 1, (size_t)sl, in) != (size_t)sl ||
            fread(sz, 1, 8, in) != 8 || strchr(f[i].suffix, '/') || strstr(f[i].suffix, "..") || strlen(f[i].suffix) != (size_t)sl) {
            rc = CB_E_DB;
            break;
        }
        for (int k = 7; k >= 0; k--) f[i].size = f[i].size << 8 | sz[k];
    }
    if (rc == CB_OK && fgetc(in) != EOF) rc = CB_E_DB;
    fclose(in);
    if (rc != CB_OK) { free(f); return rc; }
    *out = f;
    *n = (int)cnt;
    return CB_OK;
}

// ---- the copy ------------------------------------------------------------------------------

int cb_backup_copy(const char *db_path, const char *dest) {
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        CB_ERROR(MOD, "open %s: %s", db_path, db ? sqlite3_errmsg(db) : "out of memory");
        sqlite3_close(db);
        return CB_E_DB;
    }
    sqlite3_busy_timeout(db, 5000);
    (void)unlink(dest);   // VACUUM INTO refuses an existing file
    sqlite3_stmt *s = NULL;
    int rc = CB_E_DB;
    if (sqlite3_prepare_v2(db, "VACUUM INTO ?1", -1, &s, NULL) == SQLITE_OK && sqlite3_bind_text(s, 1, dest, -1, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_step(s) == SQLITE_DONE)
        rc = CB_OK;
    else
        CB_ERROR(MOD, "copy: %s", sqlite3_errmsg(db));
    sqlite3_finalize(s);
    sqlite3_close(db);
    return rc;
}

// The file opens and PRAGMA integrity_check answers "ok".
static bool db_is_sound(const char *path) {
    sqlite3 *db = NULL;
    bool ok = false;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK) {
        sqlite3_stmt *s = NULL;
        if (sqlite3_prepare_v2(db, "PRAGMA integrity_check", -1, &s, NULL) == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW) {
            const unsigned char *t = sqlite3_column_text(s, 0);
            ok = t && strcmp((const char *)t, "ok") == 0;
        }
        sqlite3_finalize(s);
    }
    sqlite3_close(db);
    return ok;
}

// ---- restore -------------------------------------------------------------------------------

int cb_backup_restore(const cb_blob *blob, const char *key, const char *db_path) {
    if (access(db_path, F_OK) == 0) return CB_OK;
    char tmp[1100], mkey[300], mtmp[1200], fkey[400], fpath[1200], ftmp[1300];
    snprintf(tmp, sizeof tmp, "%s.restore", db_path);
    (void)unlink(tmp);
    int rc = blob->get(blob->ud, key, tmp);
    if (rc == CB_E_NOT_FOUND) {
        CB_WARN(MOD, "no database at %s and no backup stored under %s: starting empty", db_path, key);
        return CB_OK;
    }
    if (rc != CB_OK) {
        CB_ERROR(MOD, "no database at %s and the backup could not be fetched (%s): not starting", db_path, cb_strerror(rc));
        (void)unlink(tmp);
        return rc;
    }
    if (!db_is_sound(tmp)) {
        CB_ERROR(MOD, "the backup fetched from %s fails its integrity check: not starting", key);
        (void)unlink(tmp);
        return CB_E_DB;
    }
    // The write-behind layer's files the copy needs (a copy uploaded before there were any has no manifest).
    snprintf(mkey, sizeof mkey, "%s.manifest", key);
    snprintf(mtmp, sizeof mtmp, "%s.manifest", tmp);
    cb_store_file *f = NULL;
    int n = 0;
    rc = blob->get(blob->ud, mkey, mtmp);
    if (rc == CB_E_NOT_FOUND) rc = CB_OK;
    else if (rc == CB_OK && (rc = mf_read(mtmp, &f, &n)) != CB_OK) CB_ERROR(MOD, "the manifest %s does not parse: not starting", mkey);
    else if (rc != CB_OK) CB_ERROR(MOD, "the manifest %s could not be fetched (%s): not starting", mkey, cb_strerror(rc));
    (void)unlink(mtmp);
    for (int i = 0; rc == CB_OK && i < n; i++) {
        snprintf(fkey, sizeof fkey, "%s%s", key, f[i].suffix);
        snprintf(fpath, sizeof fpath, "%s%s", db_path, f[i].suffix);
        snprintf(ftmp, sizeof ftmp, "%s.restore", fpath);
        if ((rc = blob->get(blob->ud, fkey, ftmp)) != CB_OK || rename(ftmp, fpath) != 0) {
            CB_ERROR(MOD, "%s, named by the manifest, could not be fetched (%s): not starting", fkey, cb_strerror(rc));
            (void)unlink(ftmp);
            if (rc == CB_OK) rc = CB_E_IO;
        }
    }
    // The marker goes before the database: a start that finds the database finds it too.
    snprintf(fpath, sizeof fpath, "%s" CB_STORE_RESTORED_SUFFIX, db_path);
    FILE *mk = rc == CB_OK ? fopen(fpath, "wb") : NULL;
    if (rc == CB_OK && (!mk || fclose(mk) != 0)) rc = CB_E_IO;
    if (rc == CB_OK && rename(tmp, db_path) != 0) {
        CB_ERROR(MOD, "rename %s: cannot place the restored database", tmp);
        rc = CB_E_IO;
    }
    if (rc != CB_OK) {
        (void)unlink(tmp);
        for (int i = 0; i < n; i++) {
            snprintf(fpath, sizeof fpath, "%s%s", db_path, f[i].suffix);
            (void)unlink(fpath);
        }
        free(f);
        return rc;
    }
    free(f);
    CB_INFO(MOD, "restored %s from %s with %d file(s) beside it", db_path, key, n);
    return CB_OK;
}

// ---- upload --------------------------------------------------------------------------------

// The first `size` bytes of `path` under `key`: a write-behind layer's file may be longer on
// disk than what it holds (a segment made at its full size and mapped).
static int put_prefix(cb_backup *b, const char *key, const char *path, int64_t size) {
    struct stat st;
    if (stat(path, &st) != 0) return CB_E_IO;
    if (st.st_size <= size) return b->blob.put(b->blob.ud, key, path);
    FILE *in = fopen(path, "rb"), *out = fopen(b->tmp, "wb");
    int rc = in && out ? CB_OK : CB_E_IO;
    uint8_t buf[65536];
    for (int64_t left = size; rc == CB_OK && left > 0;) {
        size_t k = left < (int64_t)sizeof buf ? (size_t)left : sizeof buf;
        if (fread(buf, 1, k, in) != k || fwrite(buf, 1, k, out) != k) rc = CB_E_IO;
        left -= (int64_t)k;
    }
    if (in) fclose(in);
    if (out && fclose(out) != 0) rc = CB_E_IO;
    if (rc == CB_OK) rc = b->blob.put(b->blob.ud, key, b->tmp);
    (void)unlink(b->tmp);
    return rc;
}

static const cb_store_file *find_file(const cb_store_file *f, int n, const char *suffix) {
    for (int i = 0; i < n; i++) if (strcmp(f[i].suffix, suffix) == 0) return &f[i];
    return NULL;
}

// The files the bucket's manifest names, for the deletes after the next one (a failure
// leaves the list empty: what it named stays in the bucket).
static void learn_listed(cb_backup *b) {
    char mkey[300];
    mf_key(b, mkey, sizeof mkey);
    if (b->blob.get && b->blob.get(b->blob.ud, mkey, b->tmp) == CB_OK) (void)mf_read(b->tmp, &b->up, &b->n_up);
    (void)unlink(b->tmp);
    for (int i = 0; i < b->n_up; i++) b->up[i].size = -1;   // sizes unknown: every one goes up again
    b->listed = true;
}

// ---- dailies, the hook, the check-in, the status -----------------------------------------------

#define DAY_MS 86400000
// Days from the dailies kept to the oldest still looked for when old ones are swept: a restart, or a
// KEEP_DAYS lowered, leaves older ones behind, and the blob cannot list.
#define SWEEP_DAYS 31

static bool ping_parse(const char *url, char *host, size_t hcap, int *port, char *path, size_t pcap, char *query, size_t qcap);

static int64_t b_now(const cb_backup *b) { return b->now_ms ? b->now_ms(b->now_ud) : cb_now_ms(); }

// The UTC day (days since 1970-01-01) of a wall-clock time.
static int64_t day_of(int64_t ms) { return ms >= 0 ? ms / DAY_MS : -((-ms + DAY_MS - 1) / DAY_MS); }

static void day_text(int64_t day, char *out, size_t cap) {
    int64_t y;
    int m, d;
    cb_civil_from_days(day, &y, &m, &d);
    snprintf(out, cap, "%04lld-%02d-%02d", (long long)y, m, d);
}

static void daily_key(const cb_backup *b, int64_t day, char *out, size_t cap) {
    char date[32];
    day_text(day, date, sizeof date);
    snprintf(out, cap, "%s.daily/%s", b->key, date);
}

// THE DAY OF THE LAST DAILY, kept across a restart. A new process does not remember that today already has its
// daily; the marker beside the database says it for any place, and a directory place is asked as well.
static bool parse_day(const char *text, int64_t *day) {
    char iso[40];
    snprintf(iso, sizeof iso, "%.10sT00:00:00Z", text);
    int64_t ms;
    if (cb_iso8601_parse(iso, strlen(iso), &ms) != CB_OK) return false;
    *day = day_of(ms);
    return true;
}

// Written after each daily, atomically: a marker that is half written would be a day that never was.
static void marker_write(cb_backup *b, int64_t day) {
    char text[40], tmp[sizeof b->marker + 8];
    day_text(day, text, sizeof text);
    snprintf(tmp, sizeof tmp, "%s.new", b->marker);
    const int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    bool ok = fd >= 0;
    if (ok) {
        const size_t n = strlen(text);
        text[n] = '\n';
        ok = write(fd, text, n + 1) == (ssize_t)(n + 1) && fsync(fd) == 0;
        ok = close(fd) == 0 && ok;
    }
    if (ok && rename(tmp, b->marker) != 0) ok = false;
    if (!ok) {
        (void)unlink(tmp);
        CB_WARN(MOD, "the day of the last daily could not be written to %s: a restart today may keep a second daily", b->marker);
    }
}

// The first backup of this process: today's daily may be there already.
static void seed_daily(cb_backup *b, int64_t today) {
    b->seeded = true;
    if (b->keep_days <= 0) return;
    char text[64];
    FILE *f = fopen(b->marker, "rb");
    if (f) {
        const size_t n = fread(text, 1, sizeof text - 1, f);
        fclose(f);
        text[n] = 0;
        int64_t day;
        if (parse_day(text, &day) && day > b->daily_day) b->daily_day = day;
    }
    if (b->dir[0]) {
        char key[300], path[1200];
        struct stat st;
        daily_key(b, today, key, sizeof key);
        if (cb_blob_dir_key_path(b->dir, key, path, sizeof path) == CB_OK && stat(path, &st) == 0 && S_ISREG(st.st_mode) &&
            today > b->daily_day)
            b->daily_day = today;
    }
}

void cb_backup_configure(cb_backup *b, const cb_backup_opts *o) {
    b->keep_days = o->keep_days;
    snprintf(b->dir, sizeof b->dir, "%s", o->dir ? o->dir : "");
    snprintf(b->hook, sizeof b->hook, "%s", o->hook ? o->hook : "");
    b->hook_timeout_s = o->hook_timeout_s > 0 ? o->hook_timeout_s : 600;
    b->now_ms = o->now_ms;
    b->now_ud = o->now_ud;
    b->ping_on = o->ping_url && *o->ping_url && ping_parse(o->ping_url, b->ping_host, sizeof b->ping_host, &b->ping_port, b->ping_path,
                                                          sizeof b->ping_path, b->ping_query, sizeof b->ping_query);
    if (o->ping_url && *o->ping_url && !b->ping_on) CB_ERROR(MOD, "CBASE_BACKUP_PING_URL is not an https URL: no check-in is sent");
}

void cb_backup_get_status(const cb_backup *b, cb_backup_status *out) {
    pthread_mutex_lock((pthread_mutex_t *)&b->mu);
    *out = b->st;
    pthread_mutex_unlock((pthread_mutex_t *)&b->mu);
    out->ok = atomic_load(&b->ok);
    out->failed = atomic_load(&b->failed);
    out->running = true;
}

// A failure of `what`, for the status.
static void note_failure(cb_backup *b, int64_t now, const char *what, const char *why) {
    pthread_mutex_lock(&b->mu);
    b->st.last_fail_ms = now;
    snprintf(b->st.last_fail_reason, sizeof b->st.last_fail_reason, "%s: %s", what, why);
    pthread_mutex_unlock(&b->mu);
}

static void time_text(int64_t ms, char *out, size_t cap) {
    if (ms <= 0 || cb_iso8601(ms, out, cap) < 0) snprintf(out, cap, "never");
    else out[19] = 0;   // to the second
}

// The one INFO line per backup: when the last good one, the last daily and the last failure were, and the counts.
static void log_status(cb_backup *b) {
    cb_backup_status s;
    cb_backup_get_status(b, &s);
    char ok[40], daily[40], fail[40];
    time_text(s.last_ok_ms, ok, sizeof ok);
    time_text(s.last_daily_ms, daily, sizeof daily);
    time_text(s.last_fail_ms, fail, sizeof fail);
    CB_INFO(MOD, "backup status: last ok %s, last daily %s, ok=%ld failed=%ld dailies=%ld off-site ok=%ld off-site failed=%ld; last failure %s%s%s",
            ok, daily, s.ok, s.failed, s.dailies, s.offsite_ok, s.offsite_failed, fail, s.last_fail_ms > 0 ? ": " : "",
            s.last_fail_ms > 0 ? s.last_fail_reason : "");
}

// Dailies from keep_days back (the day that just aged out) and older are deleted.
static void sweep_dailies(cb_backup *b, int64_t today) {
    if (!b->blob.del) {
        if (!b->del_said) CB_WARN(MOD, "this backup place cannot delete: daily copies older than %d days stay", b->keep_days);
        b->del_said = true;
        return;
    }
    int failed = 0;
    char key[300];
    for (int k = b->keep_days; k < b->keep_days + SWEEP_DAYS; k++) {
        daily_key(b, today - k, key, sizeof key);
        if (b->blob.del(b->blob.ud, key) != CB_OK) failed++;
    }
    if (failed) CB_WARN(MOD, "%d old daily copy(ies) could not be deleted: they stay", failed);
}

// The off-site hook for the daily at `dkey`: true when there is none or it exited 0.
static bool run_hook(cb_backup *b, int64_t now, const char *dkey) {
    if (!b->hook[0]) return true;
    char arg[900];
    if (b->dir[0]) {
        if (cb_blob_dir_key_path(b->dir, dkey, arg, sizeof arg) != CB_OK) snprintf(arg, sizeof arg, "%s", dkey);
    } else {
        snprintf(arg, sizeof arg, "%s", dkey);
    }
    cb_hook_result hr;
    const int rc = cb_hook_run(b->ctx->spawner, b->hook, arg, b->hook_timeout_s, &hr);
    char tail[sizeof hr.tail];
    snprintf(tail, sizeof tail, "%s", hr.tail);
    for (char *c = tail; *c; c++) if (*c == '\n' || *c == '\r') *c = '|';
    pthread_mutex_lock(&b->mu);
    if (rc == CB_OK) b->st.offsite_ok++;
    else b->st.offsite_failed++;
    b->st.last_hook_ms = now;
    b->st.last_hook_ok = rc == CB_OK;
    b->st.last_hook_exit = hr.status;
    pthread_mutex_unlock(&b->mu);
    if (rc == CB_OK) {
        CB_INFO(MOD, "off-site hook exited 0%s%s", tail[0] ? ": " : "", tail);
        return true;
    }
    char why[96];
    if (hr.timed_out) snprintf(why, sizeof why, "timed out after %d s", b->hook_timeout_s);
    else if (hr.status >= 0) snprintf(why, sizeof why, "exit status %d", hr.status);
    else snprintf(why, sizeof why, "did not run");
    CB_ERROR(MOD, "off-site hook failed (%s, status %d): %s", why, hr.status, tail);
    note_failure(b, now, "off-site hook failed", why);
    return false;
}

// https://host[:port][/path][?query]: the parts, or false.
static bool ping_parse(const char *url, char *host, size_t hcap, int *port, char *path, size_t pcap, char *query, size_t qcap) {
    static const char HTTPS[] = "https://";
    if (strncmp(url, HTTPS, sizeof HTTPS - 1) != 0) return false;
    // The URL is written into a request line: a blank or a control byte (CR, LF) would split or forge it, and a
    // '#' starts a fragment no server is sent.
    for (const unsigned char *c = (const unsigned char *)url; *c; c++)
        if (*c <= ' ' || *c == 0x7f || *c == '#') return false;
    const char *h = url + sizeof HTTPS - 1;
    const char *end = h + strcspn(h, "/?");
    const char *colon = memchr(h, ':', (size_t)(end - h));
    const size_t hl = (size_t)((colon ? colon : end) - h);
    if (hl == 0 || hl >= hcap || memchr(h, '@', (size_t)(end - h)) || memchr(h, '[', (size_t)(end - h))) return false;
    memcpy(host, h, hl);
    host[hl] = 0;
    int64_t p = 443;
    if (colon && !num_parse_i64(colon + 1, (size_t)(end - colon - 1), 1, 65535, &p)) return false;
    *port = (int)p;
    const char *q = strchr(end, '?');
    const size_t pl = q ? (size_t)(q - end) : strlen(end);
    if (pl >= pcap || (q && strlen(q) >= qcap)) return false;
    memcpy(path, end, pl);
    path[pl] = 0;
    snprintf(query, qcap, "%s", q ? q : "");
    return true;
}

// POST to the check-in URL, or to "<url>/fail". The URL is a secret of the service's (it names the check):
// the log says the host only. A check-in that does not get through is logged, never a failed backup.
static void send_ping(cb_backup *b, bool fail) {
    if (!b->ping_on) return;
    char path[sizeof b->ping_path + sizeof b->ping_query + 8];
    if (fail) {
        size_t n = strlen(b->ping_path);
        while (n > 0 && b->ping_path[n - 1] == '/') n--;
        snprintf(path, sizeof path, "%.*s/fail%s", (int)n, b->ping_path, b->ping_query);
    } else {
        snprintf(path, sizeof path, "%s%s", b->ping_path[0] ? b->ping_path : "/", b->ping_query);
    }
    cb_https_response r;
    memset(&r, 0, sizeof r);
    const int rc = cb_https_request(b->ping_host, b->ping_port, "POST", path, "", "", 0, 10000, &r);
    if (rc != CB_OK) CB_WARN(MOD, "the check-in to %s did not get through: %s", b->ping_host, r.why);
    else if (r.status < 200 || r.status > 299) CB_WARN(MOD, "the check-in to %s answered %d", b->ping_host, r.status);
    cb_https_response_free(&r);
}

int cb_backup_once(cb_backup *b) {
    // The database is copied only when it changed; a write-behind layer's files (the move
    // journal's segments) go beside it, so no move waits for the tables to be copied.
    cb_store *st = b->ctx->store;
    const bool wb = st->app_backup_mark && st->app_backup_files && st->app_backup_release;
    uint64_t mark = 0;
    int rc = wb ? st->app_backup_mark(st, &mark) : CB_OK;   // before the copy: what it may lack is at or after
    if (wb && !b->listed && rc == CB_OK) learn_listed(b);
    unsigned long seen = cb_store_local_changes(st);
    int64_t t0 = cb_mono_us();
    const int64_t now = b_now(b);
    const int64_t day = day_of(now);
    if (!b->seeded) seed_daily(b, day);
    // A daily is the day's FIRST backup, so only a day after the last daily gets one: a clock stepped back
    // must not rewrite an earlier day's.
    const bool want_daily = b->keep_days > 0 && day > b->daily_day;
    const bool behind = b->keep_days > 0 && day < b->daily_day;
    if (behind && !b->behind_said) {
        char now_day[40], last_day[40];
        day_text(day, now_day, sizeof now_day);
        day_text(b->daily_day, last_day, sizeof last_day);
        CB_WARN(MOD, "the clock reads %s, behind the last daily's day %s: no daily is kept until it passes that day", now_day, last_day);
    }
    b->behind_said = behind;
    const bool changed = !b->db_up || seen != b->synced;
    bool sent = false, daily_put = false;
    char dkey[300];
    if (rc == CB_OK && (changed || want_daily)) {
        rc = cb_backup_copy(b->ctx->cfg->db_path, b->tmp);
        if (rc == CB_OK && changed) rc = b->blob.put(b->blob.ud, b->key, b->tmp);
        if (rc == CB_OK && want_daily) {
            daily_key(b, day, dkey, sizeof dkey);
            rc = b->blob.put(b->blob.ud, dkey, b->tmp);
            daily_put = rc == CB_OK;
        }
        (void)unlink(b->tmp);
        if (rc == CB_OK) {
            if (changed) {
                b->synced = seen;
                b->db_up = true;
                b->db_mark = mark;
            }
            sent = true;
        }
    }
    cb_store_file *f = NULL;
    int n = 0;
    if (rc == CB_OK && wb) rc = st->app_backup_files(st, b->db_mark, &f, &n);
    bool named = sent;   // a new copy, or a file new or longer: the manifest is written again
    char key[400], path[1200];
    for (int i = 0; rc == CB_OK && i < n; i++) {
        const cb_store_file *u = find_file(b->up, b->n_up, f[i].suffix);
        if (u && u->size == f[i].size) continue;
        snprintf(key, sizeof key, "%s%s", b->key, f[i].suffix);
        snprintf(path, sizeof path, "%s%s", b->ctx->cfg->db_path, f[i].suffix);
        rc = put_prefix(b, key, path, f[i].size);
        named = true;
    }
    if (rc == CB_OK && wb && !named) named = n != b->n_up;
    if (rc == CB_OK && wb && named) {
        char mkey[300];
        mf_key(b, mkey, sizeof mkey);
        rc = mf_write(b->tmp, f, n);
        if (rc == CB_OK) rc = b->blob.put(b->blob.ud, mkey, b->tmp);
        (void)unlink(b->tmp);
        if (rc == CB_OK) {
            // What the last manifest named and this one does not is no restore's any more.
            for (int i = 0; b->blob.del && i < b->n_up; i++)
                if (!find_file(f, n, b->up[i].suffix)) {
                    snprintf(key, sizeof key, "%s%s", b->key, b->up[i].suffix);
                    if (b->blob.del(b->blob.ud, key) != CB_OK) CB_WARN(MOD, "%s could not be deleted: it stays", key);
                }
            free(b->up);
            b->up = f;
            b->n_up = n;
            f = NULL;
            sent = true;
        }
    }
    free(f);
    // The layer's files before the uploaded copy's mark are no restore's: they may go.
    if (rc == CB_OK && wb && b->db_up) st->app_backup_release(st, b->db_mark);
    if (rc != CB_OK) {
        atomic_fetch_add(&b->failed, 1);
        CB_ERROR(MOD, "backup failed (%s): the next tick retries", cb_strerror(rc));
        note_failure(b, now, "backup", cb_strerror(rc));
        b->fail_streak++;
        b->owe_ok = true;
        // Told on the first failure of a run and then now and then, not on every tick.
        if (b->fail_streak == 1 || b->fail_streak % 10 == 0) send_ping(b, true);
        log_status(b);
        return rc < 0 ? rc : CB_E_IO;
    }
    b->fail_streak = 0;
    if (!sent) return 0;
    atomic_fetch_add(&b->ok, 1);
    pthread_mutex_lock(&b->mu);
    b->st.last_ok_ms = now;
    pthread_mutex_unlock(&b->mu);
    CB_INFO(MOD, "backed up to %s in %lld ms (%d file(s) beside it)", b->key, (long long)((cb_mono_us() - t0) / 1000), n);
    if (daily_put) {
        const int64_t prev = b->daily_day;
        b->daily_day = day;
        marker_write(b, day);
        pthread_mutex_lock(&b->mu);
        b->st.last_daily_ms = now;
        b->st.dailies++;
        pthread_mutex_unlock(&b->mu);
        // A clock that jumped forward makes every daily look old: the sweep waits for a day that follows.
        if (prev != INT64_MIN && day > prev + 2) {
            char from[40], to[40];
            day_text(prev, from, sizeof from);
            day_text(day, to, sizeof to);
            CB_WARN(MOD, "the last daily was %s and today is %s: the sweep of old daily copies is skipped this time", from, to);
        } else {
            sweep_dailies(b, day);
        }
        const bool offsite = run_hook(b, now, dkey);
        if (!offsite) b->hook_fail_day = day;
        send_ping(b, !offsite);
        b->owe_ok = false;
    } else if (b->owe_ok) {
        // A failure was told and no daily is due: the check still has to hear that the backups work again,
        // unless the day's off-site step is what failed.
        if (b->hook_fail_day != day) send_ping(b, false);
        b->owe_ok = false;
    }
    log_status(b);
    return 1;
}

static void backup_job(void *ud) {
    cb_backup *b = ud;
    (void)cb_backup_once(b);
    atomic_store(&b->running, false);
}

void cb_backup_tick(cb_backup *b) {
    bool expect = false;
    if (!atomic_compare_exchange_strong(&b->running, &expect, true)) return;   // one is still running
    // (No early "unchanged" check here: a write-behind layer's files change without the file.)
    if (!b->ctx->job_pool || cb_pool_submit(b->ctx->job_pool, backup_job, b) != CB_OK) atomic_store(&b->running, false);
}

static void on_timer(cb_loop *l, void *ud) {
    cb_backup *b = ud;
    cb_backup_tick(b);
    cb_loop_timer(l, b->interval_ms, on_timer, b);
}

cb_backup *cb_backup_start(cb_ctx *ctx, const cb_blob *blob, const char *key, int64_t interval_ms) {
    cb_backup *b = calloc(1, sizeof *b);
    if (!b) return NULL;
    b->ctx = ctx;
    b->blob = *blob;
    b->interval_ms = interval_ms;
    b->daily_day = INT64_MIN;
    b->hook_fail_day = INT64_MIN;
    pthread_mutex_init(&b->mu, NULL);
    snprintf(b->key, sizeof b->key, "%s", key);
    snprintf(b->tmp, sizeof b->tmp, "%s.backup", ctx->cfg->db_path);
    snprintf(b->marker, sizeof b->marker, "%s.backup-daily", ctx->cfg->db_path);
    // The first tick uploads a copy whatever it finds: a start may have replayed a
    // write-behind layer's files into the file, and its numbering starts again.
    if (interval_ms > 0 && ctx->loop) cb_loop_timer(ctx->loop, interval_ms, on_timer, b);
    return b;
}

void cb_backup_stop(cb_backup *b) {
    if (!b) return;
    free(b->up);
    pthread_mutex_destroy(&b->mu);
    free(b);
}

void cb_backup_counts(const cb_backup *b, long *ok, long *failed) {
    if (ok) *ok = atomic_load(&b->ok);
    if (failed) *failed = atomic_load(&b->failed);
}

// ---- serve ---------------------------------------------------------------------------------

// What the environment says: the place, the key, the interval and the dailies, hook and check-in.
typedef struct { const char *path; } db_where;

typedef struct {
    cb_blob        blob;
    char           key[256];
    int64_t        interval_ms;
    char           dir[600];    // the directory place's root, "" for a bucket
    char           hook[600];
    char           ping[400];
    cb_backup_opts o;           // points into this struct's own strings: copied by cb_backup_configure
} place;

static const char *env_str(const char *name) {
    const char *v = getenv(name);
    return v && *v ? v : NULL;
}

// An integer setting in lo..hi, `dflt` when unset; CB_E_INVALID (logged) when it does not parse or is out of range.
static int env_int(const char *name, int dflt, int lo, int hi, int *out) {
    const char *v = env_str(name);
    int64_t n = dflt;
    if (v && !num_parse_i64(v, strlen(v), lo, hi, &n)) {
        CB_ERROR(MOD, "%s=%s is not a whole number from %d to %d", name, v, lo, hi);
        return CB_E_INVALID;
    }
    *out = (int)n;
    return CB_OK;
}

// Whether `key` under `dir` is the database file: the same directory after symlinks and the same name, or the
// same file (a hard link) when both exist.
static bool key_is_database(const char *dir, const char *key, const char *db_path) {
    char kp[1300];
    if (!db_path || !*db_path || cb_blob_dir_key_path(dir, key, kp, sizeof kp) != CB_OK) return false;
    struct stat a, c;
    if (stat(kp, &a) == 0 && stat(db_path, &c) == 0 && a.st_dev == c.st_dev && a.st_ino == c.st_ino) return true;
    char kd[1300], dd[1300], kr[PATH_MAX], dr[PATH_MAX];
    snprintf(kd, sizeof kd, "%s", kp);
    snprintf(dd, sizeof dd, "%s", db_path);
    char *ks = strrchr(kd, '/'), *ds = strrchr(dd, '/');
    const char *kbase = ks ? ks + 1 : kd, *dbase = ds ? ds + 1 : dd;
    if (ks) *ks = 0;
    else snprintf(kd, sizeof kd, ".");
    if (ds) *ds = 0;
    else snprintf(dd, sizeof dd, ".");
    if (!realpath(kd, kr) || !realpath(dd, dr)) return false;
    return strcmp(kr, dr) == 0 && strcmp(kbase, dbase) == 0;
}

// CB_OK with *pl filled, CB_E_NOT_FOUND when no place is configured, CB_E_INVALID (logged) for a setting
// that is refused, or the open's CB_E_*. The blob is the caller's to close.
static int env_place(place *pl, const db_where *db) {
    memset(pl, 0, sizeof *pl);
    const char *bucket = env_str("CBASE_BACKUP_BUCKET"), *dir = env_str("CBASE_BACKUP_DIR");
    if (bucket && dir) {
        CB_ERROR(MOD, "CBASE_BACKUP_BUCKET and CBASE_BACKUP_DIR are both set: name one place for the backups");
        return CB_E_INVALID;
    }
    if (!bucket && !dir) return CB_E_NOT_FOUND;
    // A key is relative and every segment of it names something (the directory place's rule, for a bucket too:
    // an object named "../x" or "a//b" is never what was meant). It must also fit, with what is added to it.
    const char *k = env_str("CBASE_BACKUP_KEY");
    char shape[sizeof pl->key + 16];
    if (k && (strlen(k) >= sizeof pl->key || cb_blob_dir_key_path("", k, shape, sizeof shape) != CB_OK)) {
        CB_ERROR(MOD, "CBASE_BACKUP_KEY=%s is not a relative key of at most %zu characters without empty, . or .. segments", k,
                 sizeof pl->key - 1);
        return CB_E_INVALID;
    }
    snprintf(pl->key, sizeof pl->key, "%s", k ? k : "cbase/latest.sqlite");
    int secs, keep, hook_s;
    if (env_int("CBASE_BACKUP_INTERVAL_S", 60, 1, 86400, &secs) != CB_OK) return CB_E_INVALID;
    pl->interval_ms = (int64_t)secs * 1000;
    if (env_int("CBASE_BACKUP_KEEP_DAYS", 14, 1, 3650, &keep) != CB_OK) return CB_E_INVALID;
    if (env_int("CBASE_BACKUP_HOOK_TIMEOUT_S", 600, 1, 86400, &hook_s) != CB_OK) return CB_E_INVALID;
    const char *hook = env_str("CBASE_BACKUP_HOOK"), *ping = env_str("CBASE_BACKUP_PING_URL");
    if (hook) {
        struct stat st;
        if (hook[0] != '/' || stat(hook, &st) != 0 || !S_ISREG(st.st_mode) || access(hook, X_OK) != 0) {
            CB_ERROR(MOD, "CBASE_BACKUP_HOOK=%s is not an executable file named by its absolute path", hook);
            return CB_E_INVALID;
        }
        snprintf(pl->hook, sizeof pl->hook, "%s", hook);
    }
    if (ping) {
        char h[256], p[300], q[200];
        int port;
        if (strlen(ping) >= sizeof pl->ping || !ping_parse(ping, h, sizeof h, &port, p, sizeof p, q, sizeof q)) {
            CB_ERROR(MOD, "CBASE_BACKUP_PING_URL must be an https URL (https://host[:port]/path)");
            return CB_E_INVALID;
        }
        snprintf(pl->ping, sizeof pl->ping, "%s", ping);
    }
    pl->o = (cb_backup_opts){ .keep_days = keep, .dir = pl->dir, .hook = pl->hook, .hook_timeout_s = hook_s, .ping_url = pl->ping };
    if (dir) {
        if (strlen(dir) >= sizeof pl->dir) {
            CB_ERROR(MOD, "CBASE_BACKUP_DIR is longer than %zu characters", sizeof pl->dir - 1);
            return CB_E_INVALID;
        }
        snprintf(pl->dir, sizeof pl->dir, "%s", dir);
        if (key_is_database(dir, pl->key, db->path)) {
            CB_ERROR(MOD, "CBASE_BACKUP_KEY=%s under %s is the database file itself: a backup would be written over it; name another key", pl->key, dir);
            return CB_E_INVALID;
        }
        return cb_blob_dir_open(dir, db->path, &pl->blob);
    }
    const char *region = env_str("CBASE_BACKUP_REGION");
    const cb_blob_backend *be = cb_blob_backends[0];
    if (!be) {
        CB_ERROR(MOD, "CBASE_BACKUP_BUCKET is set, and this binary links no object store to send backups to");
        return CB_E_NOTIMPL;
    }
    return be->open(bucket, region ? region : "us-east-1", &pl->blob);
}

int cb_backup_serve_prepare(const cb_config *cfg) {
    place pl;
    const db_where db = { .path = cfg->db_path };
    int rc = env_place(&pl, &db);
    if (rc == CB_E_NOT_FOUND) return CB_OK;   // no place configured: no backups
    if (rc != CB_OK) return rc;
    rc = cb_backup_restore(&pl.blob, pl.key, cfg->db_path);
    if (pl.blob.close) pl.blob.close(pl.blob.ud);
    return rc;
}

int cb_backup_push_pre_upgrade(const cb_blob *blob, const char *key, const char *db_path) {
    char copy[1100], sent[1110], obj[400];
    if (!cb_store_local_pre_upgrade_path(db_path, copy, sizeof copy)) return CB_E_INVALID;
    snprintf(sent, sizeof sent, "%s.sent", copy);
    struct stat st;
    if (stat(copy, &st) != 0 || stat(sent, &st) == 0) return 0;
    const char *suffix = strrchr(copy, '.');   // ".pre-schema<N>"
    snprintf(obj, sizeof obj, "%s%s", key, suffix ? suffix : ".pre-upgrade");
    const int rc = blob->put(blob->ud, obj, copy);
    if (rc != CB_OK) {
        CB_ERROR(MOD, "the copy before the upgrade (%s) could not be sent to %s (%s): the next start tries again", copy, obj,
                 cb_strerror(rc));
        return rc;
    }
    FILE *f = fopen(sent, "w");
    if (f) fclose(f);
    CB_INFO(MOD, "sent the copy before the upgrade (%s) to %s", copy, obj);
    return 1;
}

// What serve started: the loop's timer owns each for the life of the process, and this list keeps them reachable
// (a test starts a few).
static cb_backup *g_serving[8];
static int g_n_serving;
// The one serve started last, for the app's read (cbase/backup.h): published once configured, read from any thread.
static _Atomic(cb_backup *) g_published;

cb_backup *cb_backup_serving(void) { return atomic_load(&g_published); }

void cb_backup_serving_status(cb_backup_status *out) {
    const cb_backup *b = atomic_load(&g_published);
    if (b) cb_backup_get_status(b, out);
}

void cb_backup_serve_start(cb_ctx *ctx) {
    place pl;
    if (!ctx->store) {   // a storeless app (cbase/app.h): there is no database of the platform's to back up
        if (env_str("CBASE_BACKUP_BUCKET") || env_str("CBASE_BACKUP_DIR"))
            CB_WARN(MOD, "CBASE_BACKUP_BUCKET or CBASE_BACKUP_DIR is set, and the app keeps no platform store: nothing is backed up");
        return;
    }
    const db_where db = { .path = ctx->cfg->db_path };
    if (env_place(&pl, &db) != CB_OK) {
        if (env_str("CBASE_BACKUP_HOOK") || env_str("CBASE_BACKUP_PING_URL"))
            CB_WARN(MOD, "CBASE_BACKUP_HOOK or CBASE_BACKUP_PING_URL is set without a backup place: nothing is backed up");
        return;
    }
    (void)cb_backup_push_pre_upgrade(&pl.blob, pl.key, ctx->cfg->db_path);
    cb_backup *b = cb_backup_start(ctx, &pl.blob, pl.key, pl.interval_ms);
    if (!b) return;
    if (g_n_serving < (int)(sizeof g_serving / sizeof g_serving[0])) g_serving[g_n_serving++] = b;
    cb_backup_configure(b, &pl.o);
    atomic_store(&g_published, b);
    char hook[64] = "";
    if (pl.hook[0]) snprintf(hook, sizeof hook, ", off-site hook set (timeout %d s)", pl.o.hook_timeout_s);
    CB_INFO(MOD, "backing up to %s %s every %lld s when the database changed; %d daily copies kept%s%s", pl.dir[0] ? pl.dir : "the bucket",
            pl.key, (long long)(pl.interval_ms / 1000), pl.o.keep_days, hook, pl.ping[0] ? ", check-in set" : "");
}
